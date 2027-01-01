package github

import (
	"bytes"
	"context"
	"encoding/json/v2"
	"fmt"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"time"

	"github.com/mikomiel/review-guard/internal/contract"
)

const (
	maxPollRepositories = 25
	maxPollLabelLen     = 50
)

// PolledPullRequest holds open pull-request metadata, target-label provenance,
// and latest decisive review state from a batched GraphQL poll query.
type PolledPullRequest struct {
	Repository       string
	Number           int
	NodeID           string
	Author           string
	State            string
	Draft            bool
	Mergeable        string
	MergeStateStatus string
	BaseRef          string
	BaseSHA          string
	HeadRef          string
	HeadSHA          string
	HeadRepo         string
	IsFork           bool
	Labels           []string
	LabelActors      map[string]string
	HasTargetLabel   bool
	LabelActor       string
	LabeledAt        string
	OwnReviewState   string
	OwnReviewID      int64
	OwnReviewNodeID  string
	OwnReviewBody    string
	OwnReviewAt      string
}

// PullRequestWatchState holds open/closed state, author, present labels, and
// unambiguous per-label actor provenance for mid-run polling cancellation.
type PullRequestWatchState struct {
	State       string
	Author      string
	Labels      []string
	LabelActors map[string]string
}

type labeledTimelineNode struct {
	TypeName  string `json:"__typename"`
	CreatedAt string `json:"createdAt"`
	Actor     *struct {
		Login string `json:"login"`
	} `json:"actor"`
	Label *struct {
		Name string `json:"name"`
	} `json:"label"`
}

type pollRepositoryNode struct {
	NameWithOwner string `json:"nameWithOwner"`
	PullRequests  struct {
		PageInfo struct {
			HasNextPage bool `json:"hasNextPage"`
		} `json:"pageInfo"`
		Nodes []struct {
			Number           int    `json:"number"`
			ID               string `json:"id"`
			State            string `json:"state"`
			IsDraft          bool   `json:"isDraft"`
			Mergeable        string `json:"mergeable"`
			MergeStateStatus string `json:"mergeStateStatus"`
			BaseRefName      string `json:"baseRefName"`
			BaseRefOid       string `json:"baseRefOid"`
			HeadRefName      string `json:"headRefName"`
			HeadRefOid       string `json:"headRefOid"`
			IsCrossRepo      bool   `json:"isCrossRepository"`
			HeadRepository   *struct {
				NameWithOwner string `json:"nameWithOwner"`
			} `json:"headRepository"`
			Author *struct {
				Login string `json:"login"`
			} `json:"author"`
			Labels struct {
				PageInfo struct {
					HasNextPage bool `json:"hasNextPage"`
				} `json:"pageInfo"`
				Nodes []struct {
					Name string `json:"name"`
				} `json:"nodes"`
			} `json:"labels"`
			TimelineItems struct {
				PageInfo struct {
					HasNextPage     bool `json:"hasNextPage"`
					HasPreviousPage bool `json:"hasPreviousPage"`
				} `json:"pageInfo"`
				Nodes []labeledTimelineNode `json:"nodes"`
			} `json:"timelineItems"`
			Reviews struct {
				PageInfo struct {
					HasNextPage     bool `json:"hasNextPage"`
					HasPreviousPage bool `json:"hasPreviousPage"`
				} `json:"pageInfo"`
				Nodes []struct {
					DatabaseID  int64  `json:"databaseId"`
					ID          string `json:"id"`
					State       string `json:"state"`
					Body        string `json:"body"`
					SubmittedAt string `json:"submittedAt"`
					Author      *struct {
						Login string `json:"login"`
					} `json:"author"`
				} `json:"nodes"`
			} `json:"reviews"`
		} `json:"nodes"`
	} `json:"pullRequests"`
}

// ListPolledPullRequests runs one batched variable-bound GraphQL query across
// repos, returning open pull requests with target-label actor provenance and
// own decisive review state. Any truncated connection fails closed with
// HISTORY_UNREADABLE.
func (c *Client) ListPolledPullRequests(ctx context.Context, repos []string, targetLabel string) ([]PolledPullRequest, error) {
	if len(repos) == 0 {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "poll repositories must not be empty")
	}
	if len(repos) > maxPollRepositories {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("poll repositories exceed maximum of %d", maxPollRepositories))
	}
	if err := validateLabel(targetLabel); err != nil {
		return nil, err
	}

	identity, err := c.GetIdentity(ctx)
	if err != nil {
		return nil, err
	}

	var varDecls strings.Builder
	var body strings.Builder
	vars := make(map[string]string, len(repos)*2)
	seen := make(map[string]bool, len(repos))
	aliases := make([]string, len(repos))

	for i, repo := range repos {
		owner, name, err := validateRepo(repo)
		if err != nil {
			return nil, err
		}
		key := strings.ToLower(owner + "/" + name)
		if seen[key] {
			return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("duplicate poll repository %q", repo))
		}
		seen[key] = true

		idx := strconv.Itoa(i)
		ownerVar := "owner" + idx
		nameVar := "name" + idx
		alias := "repo" + idx
		aliases[i] = alias

		if i > 0 {
			varDecls.WriteString(", ")
		}
		fmt.Fprintf(&varDecls, "$%s: String!, $%s: String!", ownerVar, nameVar)
		vars[ownerVar] = owner
		vars[nameVar] = name

		fmt.Fprintf(&body, `
  %s: repository(owner: $%s, name: $%s) {
    nameWithOwner
    pullRequests(states: [OPEN], first: 100, orderBy: {field: UPDATED_AT, direction: DESC}) {
      pageInfo { hasNextPage }
      nodes {
        number
        id
        state
        isDraft
        mergeable
        mergeStateStatus
        baseRefName
        baseRefOid
        headRefName
        headRefOid
        isCrossRepository
        headRepository { nameWithOwner }
        author { login }
        labels(first: 100) {
          pageInfo { hasNextPage }
          nodes { name }
        }
        timelineItems(itemTypes: [LABELED_EVENT], last: 100) {
          pageInfo { hasNextPage hasPreviousPage }
          nodes {
            __typename
            ... on LabeledEvent {
              createdAt
              actor { login }
              label { name }
            }
          }
        }
        reviews(last: 100) {
          pageInfo { hasNextPage hasPreviousPage }
          nodes {
            databaseId
            id
            state
            body
            submittedAt
            author { login }
          }
        }
      }
    }
  }`, alias, ownerVar, nameVar)
	}

	query := "query(" + varDecls.String() + ") {" + body.String() + "\n}"

	token, err := c.InstallationToken(ctx, ReviewTokenPermissions())
	if err != nil {
		return nil, err
	}

	payload, err := contract.MarshalDeterministicJSON(struct {
		Query     string            `json:"query"`
		Variables map[string]string `json:"variables"`
	}{
		Query:     query,
		Variables: vars,
	})
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalForgeError, "encode GraphQL poll query", err)
	}

	req, err := c.newRequest(ctx, http.MethodPost, c.graphQLURL(), bytes.NewReader(payload), token, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")

	raw, status, headers, err := c.doAPI(ctx, req, defaultMaxAPIBodyBytes)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, c.classifyHTTPError(status, headers, raw, contract.RefusalForgeError, contract.RefusalForgeError, "GraphQL poll query")
	}

	var resp struct {
		Errors []struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"errors"`
		Data map[string]*pollRepositoryNode `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, contract.NewRefusal(contract.RefusalForgeInvalidJSON, "invalid JSON in GraphQL poll response")
	}
	if len(resp.Errors) > 0 {
		for _, gerr := range resp.Errors {
			if strings.EqualFold(gerr.Type, "RATE_LIMITED") || containsRateLimitText(gerr.Message) {
				return nil, contract.NewRefusal(contract.RefusalForgeRateLimited, c.redactor.sanitize(gerr.Message))
			}
		}
		return nil, contract.NewRefusal(contract.RefusalForgeError, "GraphQL error: "+c.redactor.sanitize(resp.Errors[0].Message))
	}

	var results []PolledPullRequest
	for i, alias := range aliases {
		repoNode := resp.Data[alias]
		if repoNode == nil {
			return nil, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("GraphQL poll response missing repository %q", repos[i]))
		}
		repoName := repoNode.NameWithOwner
		if repoName == "" {
			repoName = repos[i]
		}
		if repoNode.PullRequests.PageInfo.HasNextPage {
			return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("pull requests for %s exceeded page limit", repoName))
		}
		for _, pr := range repoNode.PullRequests.Nodes {
			if pr.Labels.PageInfo.HasNextPage {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("labels for %s#%d exceeded page limit", repoName, pr.Number))
			}
			if pr.TimelineItems.PageInfo.HasNextPage || pr.TimelineItems.PageInfo.HasPreviousPage {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("label timeline events for %s#%d exceeded page limit", repoName, pr.Number))
			}
			if pr.Reviews.PageInfo.HasNextPage || pr.Reviews.PageInfo.HasPreviousPage {
				return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("reviews for %s#%d exceeded page limit", repoName, pr.Number))
			}

			item := PolledPullRequest{
				Repository:       repoName,
				Number:           pr.Number,
				NodeID:           pr.ID,
				State:            pr.State,
				Draft:            pr.IsDraft,
				Mergeable:        strings.ToUpper(strings.TrimSpace(pr.Mergeable)),
				MergeStateStatus: strings.ToUpper(strings.TrimSpace(pr.MergeStateStatus)),
				BaseRef:          pr.BaseRefName,
				BaseSHA:          pr.BaseRefOid,
				HeadRef:          pr.HeadRefName,
				HeadSHA:          pr.HeadRefOid,
				IsFork:           pr.IsCrossRepo,
			}
			if pr.Author != nil {
				item.Author = pr.Author.Login
			}
			if pr.HeadRepository != nil {
				item.HeadRepo = pr.HeadRepository.NameWithOwner
			}

			for _, lbl := range pr.Labels.Nodes {
				item.Labels = append(item.Labels, lbl.Name)
				if lbl.Name == targetLabel {
					item.HasTargetLabel = true
				}
			}

			var labeledAt map[string]string
			item.LabelActors, labeledAt = resolveLabelActors(item.Labels, pr.TimelineItems.Nodes)
			item.LabelActor = item.LabelActors[targetLabel]
			item.LabeledAt = labeledAt[targetLabel]

			// Select the latest decisive review authored by this reviewer identity.
			for _, rev := range pr.Reviews.Nodes {
				if rev.Author == nil || !strings.EqualFold(rev.Author.Login, identity) {
					continue
				}
				state := strings.ToUpper(rev.State)
				if state != "APPROVED" && state != "CHANGES_REQUESTED" && state != "DISMISSED" {
					continue
				}
				if item.OwnReviewID == 0 || rev.DatabaseID > item.OwnReviewID {
					item.OwnReviewID = rev.DatabaseID
					item.OwnReviewNodeID = rev.ID
					item.OwnReviewState = state
					item.OwnReviewBody = rev.Body
					item.OwnReviewAt = rev.SubmittedAt
				}
			}

			results = append(results, item)
		}
	}
	return results, nil
}

func resolveLabelActors(labels []string, events []labeledTimelineNode) (map[string]string, map[string]string) {
	present := make(map[string]bool, len(labels))
	for _, lbl := range labels {
		present[lbl] = true
	}
	type best struct {
		ts      time.Time
		has     bool
		tie     bool
		invalid bool
		actor   string
		at      string
	}
	state := make(map[string]*best, len(present))
	for _, ev := range events {
		if ev.TypeName != "LabeledEvent" || ev.Label == nil || !present[ev.Label.Name] {
			continue
		}
		name := ev.Label.Name
		b := state[name]
		if b == nil {
			b = &best{}
			state[name] = b
		}
		ts, err := time.Parse(time.RFC3339Nano, ev.CreatedAt)
		if err != nil {
			b.invalid = true
			continue
		}
		actor := ""
		if ev.Actor != nil {
			actor = ev.Actor.Login
		}
		if !b.has || ts.Compare(b.ts) > 0 {
			b.ts, b.has, b.tie, b.actor, b.at = ts, true, false, actor, ev.CreatedAt
		} else if ts.Compare(b.ts) == 0 {
			b.tie = true
		}
	}
	actors := make(map[string]string, len(state))
	labeledAt := make(map[string]string, len(state))
	for name, b := range state {
		if b.has && !b.invalid && !b.tie {
			actors[name] = b.actor
			labeledAt[name] = b.at
		}
	}
	return actors, labeledAt
}

// GetPullRequestWatchState fetches live PR state, author, labels, and per-label
// actor provenance in a single GraphQL query, failing closed on pagination truncation.
func (c *Client) GetPullRequestWatchState(ctx context.Context, repo string, number int) (*PullRequestWatchState, error) {
	owner, name, err := validateRepo(repo)
	if err != nil {
		return nil, err
	}
	if number <= 0 {
		return nil, contract.NewRefusal(contract.RefusalArgumentInvalid, "pull request number must be positive")
	}
	token, err := c.InstallationToken(ctx, ReviewTokenPermissions())
	if err != nil {
		return nil, err
	}
	const query = `query($owner: String!, $name: String!, $number: Int!) {
  repository(owner: $owner, name: $name) {
    pullRequest(number: $number) {
      state
      author { login }
      labels(first: 100) {
        pageInfo { hasNextPage }
        nodes { name }
      }
      timelineItems(itemTypes: [LABELED_EVENT], last: 100) {
        pageInfo { hasNextPage hasPreviousPage }
        nodes {
          __typename
          ... on LabeledEvent {
            createdAt
            actor { login }
            label { name }
          }
        }
      }
    }
  }
}`
	payload, err := contract.MarshalDeterministicJSON(struct {
		Query     string         `json:"query"`
		Variables map[string]any `json:"variables"`
	}{
		Query:     query,
		Variables: map[string]any{"owner": owner, "name": name, "number": number},
	})
	if err != nil {
		return nil, contract.WrapRefusal(contract.RefusalForgeError, "encode GraphQL watch query", err)
	}
	req, err := c.newRequest(ctx, http.MethodPost, c.graphQLURL(), bytes.NewReader(payload), token, "application/vnd.github+json")
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	raw, status, headers, err := c.doAPI(ctx, req, defaultMaxAPIBodyBytes)
	if err != nil {
		return nil, err
	}
	if status < 200 || status >= 300 {
		return nil, c.classifyHTTPError(status, headers, raw, contract.RefusalForgeError, contract.RefusalForgeError, "GraphQL watch query")
	}
	var resp struct {
		Errors []struct {
			Type    string `json:"type"`
			Message string `json:"message"`
		} `json:"errors"`
		Data struct {
			Repository *struct {
				PullRequest *struct {
					State  string `json:"state"`
					Author *struct {
						Login string `json:"login"`
					} `json:"author"`
					Labels struct {
						PageInfo struct {
							HasNextPage bool `json:"hasNextPage"`
						} `json:"pageInfo"`
						Nodes []struct {
							Name string `json:"name"`
						} `json:"nodes"`
					} `json:"labels"`
					TimelineItems struct {
						PageInfo struct {
							HasNextPage     bool `json:"hasNextPage"`
							HasPreviousPage bool `json:"hasPreviousPage"`
						} `json:"pageInfo"`
						Nodes []labeledTimelineNode `json:"nodes"`
					} `json:"timelineItems"`
				} `json:"pullRequest"`
			} `json:"repository"`
		} `json:"data"`
	}
	if err := json.Unmarshal(raw, &resp); err != nil {
		return nil, contract.NewRefusal(contract.RefusalForgeInvalidJSON, "invalid JSON in GraphQL watch response")
	}
	if len(resp.Errors) > 0 {
		for _, gerr := range resp.Errors {
			if strings.EqualFold(gerr.Type, "RATE_LIMITED") || containsRateLimitText(gerr.Message) {
				return nil, contract.NewRefusal(contract.RefusalForgeRateLimited, c.redactor.sanitize(gerr.Message))
			}
		}
		return nil, contract.NewRefusal(contract.RefusalForgeError, "GraphQL error: "+c.redactor.sanitize(resp.Errors[0].Message))
	}
	if resp.Data.Repository == nil || resp.Data.Repository.PullRequest == nil {
		return nil, contract.NewRefusal(contract.RefusalForgeError, fmt.Sprintf("GraphQL watch response missing %s#%d", repo, number))
	}
	pr := resp.Data.Repository.PullRequest
	if pr.Labels.PageInfo.HasNextPage {
		return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("labels for %s#%d exceeded page limit", repo, number))
	}
	if pr.TimelineItems.PageInfo.HasNextPage || pr.TimelineItems.PageInfo.HasPreviousPage {
		return nil, contract.NewRefusal(contract.RefusalHistoryUnreadable, fmt.Sprintf("label timeline events for %s#%d exceeded page limit", repo, number))
	}
	out := &PullRequestWatchState{State: pr.State}
	if pr.Author != nil {
		out.Author = pr.Author.Login
	}
	for _, lbl := range pr.Labels.Nodes {
		out.Labels = append(out.Labels, lbl.Name)
	}
	out.LabelActors, _ = resolveLabelActors(out.Labels, pr.TimelineItems.Nodes)
	return out, nil
}

// GetPullRequestState returns the current state ("open", "closed", etc.) of a
// pull request using the shared client.
func (c *Client) GetPullRequestState(ctx context.Context, repo string, number int) (string, error) {
	pr, err := c.GetPullRequest(ctx, repo, number)
	if err != nil {
		return "", err
	}
	return pr.State, nil
}

// RemoveLabel deletes label from a pull request using issue write permissions.
// HTTP 404 is treated as idempotent success when the label is already absent.
func (c *Client) RemoveLabel(ctx context.Context, repo string, number int, label string) error {
	owner, name, err := validateRepo(repo)
	if err != nil {
		return err
	}
	if number <= 0 {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, "pull request number must be positive")
	}
	if err := validateLabel(label); err != nil {
		return err
	}

	token, err := c.InstallationToken(ctx, IssueCommentWritePermissions())
	if err != nil {
		return err
	}

	endpoint := fmt.Sprintf("%s/repos/%s/%s/issues/%d/labels/%s",
		c.apiBaseURL,
		url.PathEscape(owner),
		url.PathEscape(name),
		number,
		url.PathEscape(label),
	)
	req, err := c.newRequest(ctx, http.MethodDelete, endpoint, nil, token, "application/vnd.github+json")
	if err != nil {
		return err
	}
	raw, status, headers, err := c.doAPI(ctx, req, defaultMaxAPIBodyBytes)
	if err != nil {
		return err
	}
	if status == http.StatusNotFound || (status >= 200 && status < 300) {
		return nil
	}
	return c.classifyHTTPError(status, headers, raw, contract.RefusalForgeError, contract.RefusalForgeError, "remove label")
}

func validateLabel(label string) error {
	if label == "" || strings.TrimSpace(label) != label || len(label) > maxPollLabelLen {
		return contract.NewRefusal(contract.RefusalArgumentInvalid, fmt.Sprintf("label must be 1-%d characters without surrounding whitespace", maxPollLabelLen))
	}
	for i := range len(label) {
		c := label[i]
		if c < 0x20 || c == 0x7f {
			return contract.NewRefusal(contract.RefusalArgumentInvalid, "label must not contain control characters")
		}
	}
	return nil
}
