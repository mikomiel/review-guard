package github

import (
	"context"
	"encoding/json/v2"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/mikomiel/review-guard/internal/contract"
)

func TestListPolledPullRequestsBatchedAndActorProvenance(t *testing.T) {
	t.Parallel()

	var capturedQuery atomic.Pointer[string]
	var capturedVars atomic.Pointer[map[string]string]
	var sawDelete atomic.Bool

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeResp := func(status int, v any) {
			data, _ := json.Marshal(v, json.Deterministic(true))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(data)
		}
		switch {
		case r.URL.Path == "/app":
			writeResp(http.StatusOK, map[string]any{
				"id":   testAppID,
				"slug": testAppSlug,
				"permissions": map[string]string{
					"checks":        "read",
					"contents":      "read",
					"issues":        "write",
					"metadata":      "read",
					"pull_requests": "write",
				},
			})
		case r.URL.Path == "/app/installations/67890/access_tokens":
			var req struct {
				Permissions map[string]string `json:"permissions"`
			}
			_ = json.UnmarshalRead(r.Body, &req)
			if r.Method == http.MethodPost {
				writeResp(http.StatusCreated, map[string]any{
					"token":       "test-poll-tok-" + "01",
					"expires_at":  "2099-01-01T00:00:00Z",
					"permissions": req.Permissions,
				})
				return
			}
			w.WriteHeader(http.StatusMethodNotAllowed)
		case r.URL.Path == "/graphql":
			var req struct {
				Query     string            `json:"query"`
				Variables map[string]string `json:"variables"`
			}
			if err := json.UnmarshalRead(r.Body, &req); err != nil {
				t.Errorf("decode graphql request: %v", err)
				w.WriteHeader(http.StatusBadRequest)
				return
			}
			capturedQuery.Store(&req.Query)
			capturedVars.Store(&req.Variables)
			writeResp(http.StatusOK, map[string]any{
				"data": map[string]any{
					"repo0": map[string]any{
						"nameWithOwner": "example-org/repo-a",
						"pullRequests": map[string]any{
							"pageInfo": map[string]bool{"hasNextPage": false},
							"nodes": []map[string]any{
								{
									"number":            10,
									"id":                "PR_10",
									"state":             "OPEN",
									"isDraft":           false,
									"mergeable":         "mergeable",
									"mergeStateStatus":  " blocked ",
									"baseRefName":       "main",
									"baseRefOid":        strings.Repeat("a", 40),
									"headRefName":       "feat",
									"headRefOid":        strings.Repeat("b", 40),
									"isCrossRepository": false,
									"headRepository":    map[string]string{"nameWithOwner": "example-org/repo-a"},
									"author":            map[string]string{"login": "contrib"},
									"labels": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false},
										"nodes":    []map[string]string{{"name": "review-guard"}},
									},
									"timelineItems": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
										"nodes": []map[string]any{
											{
												"__typename": "LabeledEvent",
												"createdAt":  "2026-01-01T10:00:00Z",
												"actor":      map[string]string{"login": "untrusted"},
												"label":      map[string]string{"name": "review-guard"},
											},
											{
												"__typename": "LabeledEvent",
												"createdAt":  "2026-01-01T11:00:00Z",
												"actor":      map[string]string{"login": "maintainer"},
												"label":      map[string]string{"name": "review-guard"},
											},
										},
									},
									"reviews": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
										"nodes": []map[string]any{
											{
												"databaseId":  5,
												"id":          "PRR_5",
												"state":       "APPROVED",
												"body":        "<!-- review-guard:" + strings.Repeat("c", 40) + " -->",
												"submittedAt": "2026-01-01T09:00:00Z",
												"author":      map[string]string{"login": "my-reviewer[bot]"},
											},
										},
									},
								},
							},
						},
					},
					"repo1": map[string]any{
						"nameWithOwner": "example-org/repo-b",
						"pullRequests": map[string]any{
							"pageInfo": map[string]bool{"hasNextPage": false},
							"nodes":    []any{},
						},
					},
				},
			})
		case r.Method == http.MethodDelete && r.URL.Path == "/repos/example-org/repo-a/issues/10/labels/review-guard":
			sawDelete.Store(true)
			w.WriteHeader(http.StatusOK)
		default:
			t.Errorf("unexpected request: %s %s", r.Method, r.URL.Path)
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	_, _, pkcs8 := getTestRSAKey(t)
	client := newTestClientWithKeyFile(t, srv.URL, pkcs8)
	prs, err := client.ListPolledPullRequests(context.Background(), []string{"example-org/repo-a", "example-org/repo-b"}, "review-guard")
	if err != nil {
		t.Fatalf("ListPolledPullRequests: %v", err)
	}
	if gotQ := *capturedQuery.Load(); strings.Contains(gotQ, "example-org") || strings.Contains(gotQ, "repo-a") || !strings.Contains(gotQ, "$owner0") || !strings.Contains(gotQ, "$name1") {
		t.Fatalf("expected variable-bound batched GraphQL query, got:\n%s", gotQ)
	}
	vars := *capturedVars.Load()
	if vars["owner0"] != "example-org" || vars["name0"] != "repo-a" || vars["owner1"] != "example-org" || vars["name1"] != "repo-b" {
		t.Fatalf("unexpected variables: %+v", vars)
	}
	if len(prs) != 1 {
		t.Fatalf("len(prs) = %d, want 1", len(prs))
	}
	pr := prs[0]
	if !pr.HasTargetLabel || pr.LabelActor != "maintainer" {
		t.Fatalf("unexpected label provenance: %+v", pr)
	}
	if pr.Mergeable != "MERGEABLE" || pr.MergeStateStatus != "BLOCKED" {
		t.Fatalf("unexpected mergeability: %q / %q", pr.Mergeable, pr.MergeStateStatus)
	}
	if pr.OwnReviewState != "APPROVED" || pr.OwnReviewID != 5 {
		t.Fatalf("unexpected own review state: %+v", pr)
	}

	if err := client.RemoveLabel(context.Background(), "example-org/repo-a", 10, "review-guard"); err != nil {
		t.Fatalf("RemoveLabel: %v", err)
	}
	if !sawDelete.Load() {
		t.Fatal("expected DELETE label request")
	}
}

func TestListPolledPullRequestsMergeabilityVariants(t *testing.T) {
	t.Parallel()
	_, _, pkcs8 := getTestRSAKey(t)
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app":
			writeJSONResp(t, w, http.StatusOK, map[string]any{"id": testAppID, "slug": testAppSlug, "permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "write"}})
		case "/app/installations/67890/access_tokens":
			writeJSONResp(t, w, http.StatusCreated, map[string]any{"token": "test-poll-m-tok", "expires_at": "2099-01-01T00:00:00Z", "permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "write"}})
		case "/graphql":
			mk := func(num int, m, ms string) map[string]any {
				return map[string]any{"number": num, "id": fmt.Sprintf("PR_%d", num), "state": "OPEN", "mergeable": m, "mergeStateStatus": ms, "baseRefOid": testBaseSHA, "headRefOid": testHeadSHA}
			}
			writeJSONResp(t, w, http.StatusOK, map[string]any{"data": map[string]any{"repo0": map[string]any{"nameWithOwner": "example-org/repo-a", "pullRequests": map[string]any{"nodes": []map[string]any{
				mk(1, "CONFLICTING", "DIRTY"),
				mk(2, "UNKNOWN", "UNKNOWN"),
				mk(3, "MERGEABLE", "CLEAN"),
			}}}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)
	prs, err := newTestClientWithKeyFile(t, srv.URL, pkcs8).ListPolledPullRequests(context.Background(), []string{"example-org/repo-a"}, "review-guard")
	if err != nil || len(prs) != 3 {
		t.Fatalf("prs=%d err=%v, want 3", len(prs), err)
	}
	want := [][2]string{{"CONFLICTING", "DIRTY"}, {"UNKNOWN", "UNKNOWN"}, {"MERGEABLE", "CLEAN"}}
	for i, w := range want {
		if prs[i].Mergeable != w[0] || prs[i].MergeStateStatus != w[1] {
			t.Fatalf("prs[%d] = %q/%q, want %q/%q", i, prs[i].Mergeable, prs[i].MergeStateStatus, w[0], w[1])
		}
	}
}

func TestListPolledPullRequestsLabelActorsAndWatchState(t *testing.T) {
	t.Parallel()
	_, _, pkcs8 := getTestRSAKey(t)
	var watchMode atomic.Int32
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/app":
			writeJSONResp(t, w, http.StatusOK, map[string]any{"id": testAppID, "slug": testAppSlug, "permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "write"}})
		case "/app/installations/67890/access_tokens":
			writeJSONResp(t, w, http.StatusCreated, map[string]any{"token": "test-watch-tok", "expires_at": "2099-01-01T00:00:00Z", "permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "write"}})
		case "/graphql":
			var req struct {
				Query string `json:"query"`
			}
			_ = json.UnmarshalRead(r.Body, &req)
			labels := []map[string]string{{"name": "review-guard"}, {"name": "pr-guard:hold"}, {"name": "tied"}, {"name": "badts"}}
			events := []map[string]any{
				{"__typename": "LabeledEvent", "createdAt": "2026-01-01T10:00:00Z", "actor": map[string]string{"login": "maintainer"}, "label": map[string]string{"name": "review-guard"}},
				{"__typename": "LabeledEvent", "createdAt": "2026-01-01T11:00:00Z", "actor": map[string]string{"login": "lead"}, "label": map[string]string{"name": "pr-guard:hold"}},
				{"__typename": "LabeledEvent", "createdAt": "2026-01-01T12:00:00Z", "actor": map[string]string{"login": "a"}, "label": map[string]string{"name": "tied"}},
				{"__typename": "LabeledEvent", "createdAt": "2026-01-01T12:00:00Z", "actor": map[string]string{"login": "b"}, "label": map[string]string{"name": "tied"}},
				{"__typename": "LabeledEvent", "createdAt": "not-a-timestamp", "actor": map[string]string{"login": "x"}, "label": map[string]string{"name": "badts"}},
			}
			if strings.Contains(req.Query, "pullRequest(number:") {
				lblNext := watchMode.Load() == 1
				evPrev := watchMode.Load() == 2
				writeJSONResp(t, w, http.StatusOK, map[string]any{"data": map[string]any{"repository": map[string]any{"pullRequest": map[string]any{
					"state": "OPEN", "author": map[string]string{"login": "contrib"},
					"labels":        map[string]any{"pageInfo": map[string]bool{"hasNextPage": lblNext}, "nodes": labels},
					"timelineItems": map[string]any{"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": evPrev}, "nodes": events},
				}}}})
				return
			}
			writeJSONResp(t, w, http.StatusOK, map[string]any{"data": map[string]any{"repo0": map[string]any{"nameWithOwner": "example-org/repo-a", "pullRequests": map[string]any{"nodes": []map[string]any{{
				"number": 7, "id": "PR_7", "state": "OPEN", "baseRefOid": testBaseSHA, "headRefOid": testHeadSHA,
				"author":        map[string]string{"login": "contrib"},
				"labels":        map[string]any{"pageInfo": map[string]bool{"hasNextPage": false}, "nodes": labels},
				"timelineItems": map[string]any{"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false}, "nodes": events},
			}}}}}})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	t.Cleanup(srv.Close)

	c := newTestClientWithKeyFile(t, srv.URL, pkcs8)
	prs, err := c.ListPolledPullRequests(context.Background(), []string{"example-org/repo-a"}, "review-guard")
	if err != nil || len(prs) != 1 {
		t.Fatalf("prs=%d err=%v", len(prs), err)
	}
	if a := prs[0].LabelActors; a["review-guard"] != "maintainer" || a["pr-guard:hold"] != "lead" || a["tied"] != "" || a["badts"] != "" {
		t.Fatalf("unexpected LabelActors: %+v", a)
	}
	st, err := c.GetPullRequestWatchState(context.Background(), "example-org/repo-a", 7)
	if err != nil || st.State != "OPEN" || st.Author != "contrib" || st.LabelActors["pr-guard:hold"] != "lead" || st.LabelActors["tied"] != "" || st.LabelActors["badts"] != "" {
		t.Fatalf("unexpected watch state: %+v err=%v", st, err)
	}
	watchMode.Store(1)
	if _, err := c.GetPullRequestWatchState(context.Background(), "example-org/repo-a", 7); err == nil || !strings.Contains(err.Error(), string(contract.RefusalHistoryUnreadable)) {
		t.Fatalf("expected HISTORY_UNREADABLE on labels truncation, got %v", err)
	}
	watchMode.Store(2)
	if _, err := c.GetPullRequestWatchState(context.Background(), "example-org/repo-a", 7); err == nil || !strings.Contains(err.Error(), string(contract.RefusalHistoryUnreadable)) {
		t.Fatalf("expected HISTORY_UNREADABLE on timeline truncation, got %v", err)
	}
}

func TestListPolledPullRequestsTruncationFailsClosed(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name string
		data map[string]any
	}{
		{
			name: "pullRequests hasNextPage",
			data: map[string]any{
				"repo0": map[string]any{
					"nameWithOwner": "example-org/repo-a",
					"pullRequests": map[string]any{
						"pageInfo": map[string]bool{"hasNextPage": true},
						"nodes":    []any{},
					},
				},
			},
		},
		{
			name: "labels hasNextPage",
			data: map[string]any{
				"repo0": map[string]any{
					"nameWithOwner": "example-org/repo-a",
					"pullRequests": map[string]any{
						"pageInfo": map[string]bool{"hasNextPage": false},
						"nodes": []map[string]any{{
							"number": 1,
							"state":  "OPEN",
							"labels": map[string]any{
								"pageInfo": map[string]bool{"hasNextPage": true},
								"nodes":    []any{},
							},
						}},
					},
				},
			},
		},
		{
			name: "timelineItems hasPreviousPage",
			data: map[string]any{
				"repo0": map[string]any{
					"nameWithOwner": "example-org/repo-a",
					"pullRequests": map[string]any{
						"pageInfo": map[string]bool{"hasNextPage": false},
						"nodes": []map[string]any{{
							"number": 1,
							"state":  "OPEN",
							"labels": map[string]any{
								"pageInfo": map[string]bool{"hasNextPage": false},
								"nodes":    []any{},
							},
							"timelineItems": map[string]any{
								"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": true},
								"nodes":    []any{},
							},
						}},
					},
				},
			},
		},
		{
			name: "reviews hasPreviousPage",
			data: map[string]any{
				"repo0": map[string]any{
					"nameWithOwner": "example-org/repo-a",
					"pullRequests": map[string]any{
						"pageInfo": map[string]bool{"hasNextPage": false},
						"nodes": []map[string]any{{
							"number": 1,
							"state":  "OPEN",
							"labels": map[string]any{
								"pageInfo": map[string]bool{"hasNextPage": false},
								"nodes":    []any{},
							},
							"timelineItems": map[string]any{
								"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
								"nodes":    []any{},
							},
							"reviews": map[string]any{
								"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": true},
								"nodes":    []any{},
							},
						}},
					},
				},
			},
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				writeResp := func(status int, v any) {
					data, _ := json.Marshal(v, json.Deterministic(true))
					w.Header().Set("Content-Type", "application/json")
					w.WriteHeader(status)
					_, _ = w.Write(data)
				}
				switch r.URL.Path {
				case "/app":
					writeResp(http.StatusOK, map[string]any{
						"id":   testAppID,
						"slug": testAppSlug,
						"permissions": map[string]string{
							"contents":      "read",
							"metadata":      "read",
							"pull_requests": "write",
						},
					})
				case "/app/installations/67890/access_tokens":
					var req struct {
						Permissions map[string]string `json:"permissions"`
					}
					_ = json.UnmarshalRead(r.Body, &req)
					writeResp(http.StatusCreated, map[string]any{
						"token":       "test-poll-tok-" + "02",
						"expires_at":  "2099-01-01T00:00:00Z",
						"permissions": req.Permissions,
					})
				case "/graphql":
					writeResp(http.StatusOK, map[string]any{"data": tc.data})
				default:
					w.WriteHeader(http.StatusNotFound)
				}
			}))
			defer srv.Close()

			_, _, pkcs8 := getTestRSAKey(t)
			client := newTestClientWithKeyFile(t, srv.URL, pkcs8)
			_, err := client.ListPolledPullRequests(context.Background(), []string{"example-org/repo-a"}, "review-guard")
			ref, ok := errors.AsType[*contract.RefusalError](err)
			if !ok || ref.Code != contract.RefusalHistoryUnreadable {
				t.Fatalf("got err=%v, want %s", err, contract.RefusalHistoryUnreadable)
			}
		})
	}
}

func TestListPolledPullRequestsInvalidTimestampFailsClosedActor(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeResp := func(status int, v any) {
			data, _ := json.Marshal(v, json.Deterministic(true))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(data)
		}
		switch r.URL.Path {
		case "/app":
			writeResp(http.StatusOK, map[string]any{
				"id":          testAppID,
				"slug":        testAppSlug,
				"permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "write"},
			})
		case "/app/installations/67890/access_tokens":
			var req struct {
				Permissions map[string]string `json:"permissions"`
			}
			_ = json.UnmarshalRead(r.Body, &req)
			writeResp(http.StatusCreated, map[string]any{
				"token":       "test-poll-tok-" + "03",
				"expires_at":  "2099-01-01T00:00:00Z",
				"permissions": req.Permissions,
			})
		case "/graphql":
			writeResp(http.StatusOK, map[string]any{
				"data": map[string]any{
					"repo0": map[string]any{
						"nameWithOwner": "example-org/repo-a",
						"pullRequests": map[string]any{
							"pageInfo": map[string]bool{"hasNextPage": false},
							"nodes": []map[string]any{{
								"number": 2,
								"state":  "OPEN",
								"labels": map[string]any{
									"pageInfo": map[string]bool{"hasNextPage": false},
									"nodes":    []map[string]string{{"name": "review-guard"}},
								},
								"timelineItems": map[string]any{
									"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
									"nodes": []map[string]any{{
										"__typename": "LabeledEvent",
										"createdAt":  "not-a-timestamp",
										"actor":      map[string]string{"login": "maintainer"},
										"label":      map[string]string{"name": "review-guard"},
									}},
								},
								"reviews": map[string]any{
									"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
									"nodes":    []any{},
								},
							}},
						},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	_, _, pkcs8 := getTestRSAKey(t)
	client := newTestClientWithKeyFile(t, srv.URL, pkcs8)
	prs, err := client.ListPolledPullRequests(context.Background(), []string{"example-org/repo-a"}, "review-guard")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(prs) != 1 || prs[0].LabelActor != "" {
		t.Fatalf("expected empty LabelActor on unparseable timeline timestamp, got %+v", prs)
	}
}

func TestListPolledPullRequestsEqualTimestampTieFailsClosedActor(t *testing.T) {
	t.Parallel()

	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		writeResp := func(status int, v any) {
			data, _ := json.Marshal(v, json.Deterministic(true))
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(status)
			_, _ = w.Write(data)
		}
		switch r.URL.Path {
		case "/app":
			writeResp(http.StatusOK, map[string]any{
				"id":          testAppID,
				"slug":        testAppSlug,
				"permissions": map[string]string{"contents": "read", "metadata": "read", "pull_requests": "write"},
			})
		case "/app/installations/67890/access_tokens":
			var req struct {
				Permissions map[string]string `json:"permissions"`
			}
			_ = json.UnmarshalRead(r.Body, &req)
			writeResp(http.StatusCreated, map[string]any{
				"token":       "test-poll-tok-" + "04",
				"expires_at":  "2099-01-01T00:00:00Z",
				"permissions": req.Permissions,
			})
		case "/graphql":
			writeResp(http.StatusOK, map[string]any{
				"data": map[string]any{
					"repo0": map[string]any{
						"nameWithOwner": "example-org/repo-a",
						"pullRequests": map[string]any{
							"pageInfo": map[string]bool{"hasNextPage": false},
							"nodes": []map[string]any{
								{
									"number": 3,
									"state":  "OPEN",
									"labels": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false},
										"nodes":    []map[string]string{{"name": "review-guard"}},
									},
									"timelineItems": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
										"nodes": []map[string]any{
											{
												"__typename": "LabeledEvent",
												"createdAt":  "2026-01-01T10:00:00Z",
												"actor":      map[string]string{"login": "untrusted"},
												"label":      map[string]string{"name": "review-guard"},
											},
											{
												"__typename": "LabeledEvent",
												"createdAt":  "2026-01-01T12:00:00+02:00",
												"actor":      map[string]string{"login": "maintainer"},
												"label":      map[string]string{"name": "review-guard"},
											},
										},
									},
									"reviews": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
										"nodes":    []any{},
									},
								},
								{
									"number": 4,
									"state":  "OPEN",
									"labels": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false},
										"nodes":    []map[string]string{{"name": "review-guard"}},
									},
									"timelineItems": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
										"nodes": []map[string]any{
											{
												"__typename": "LabeledEvent",
												"createdAt":  "2026-01-01T10:00:00Z",
												"actor":      map[string]string{"login": "untrusted"},
												"label":      map[string]string{"name": "review-guard"},
											},
											{
												"__typename": "LabeledEvent",
												"createdAt":  "2026-01-01T12:00:00+02:00",
												"actor":      map[string]string{"login": "other"},
												"label":      map[string]string{"name": "review-guard"},
											},
											{
												"__typename": "LabeledEvent",
												"createdAt":  "2026-01-01T10:01:00Z",
												"actor":      map[string]string{"login": "maintainer"},
												"label":      map[string]string{"name": "review-guard"},
											},
										},
									},
									"reviews": map[string]any{
										"pageInfo": map[string]bool{"hasNextPage": false, "hasPreviousPage": false},
										"nodes":    []any{},
									},
								},
							},
						},
					},
				},
			})
		default:
			w.WriteHeader(http.StatusNotFound)
		}
	}))
	defer srv.Close()

	_, _, pkcs8 := getTestRSAKey(t)
	client := newTestClientWithKeyFile(t, srv.URL, pkcs8)
	prs, err := client.ListPolledPullRequests(context.Background(), []string{"example-org/repo-a"}, "review-guard")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(prs) != 2 {
		t.Fatalf("len(prs) = %d, want 2", len(prs))
	}
	if prs[0].LabelActor != "" || prs[0].LabeledAt != "" {
		t.Fatalf("PR#3 equal-timestamp tie must fail closed with empty actor/time, got %+v", prs[0])
	}
	if prs[1].LabelActor != "maintainer" || prs[1].LabeledAt != "2026-01-01T10:01:00Z" {
		t.Fatalf("PR#4 strictly newer event after earlier tie must resolve cleanly, got %+v", prs[1])
	}
}
