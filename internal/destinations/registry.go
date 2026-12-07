package destinations

import (
	"net/http"
	"sync"

	"github.com/makizm/alertmux/internal/ordered"
	"github.com/makizm/alertmux/internal/store"
)

// Validator checks a sanitized config. secrets are the submitted values (nil = clear, missing = keep);
// existing are the stored ones.
type Validator func(config map[string]any, secrets map[string]*string, existing map[string]string) []string

type Kind struct {
	ID    string
	Label string
	// Category "mail" delivers the original message; "chat" posts a summary to a channel.
	Category   string
	SecretKeys []string
	Validate   Validator
	Build      func(r *store.DestinationRecord, client *http.Client) Destination
}

// Kinds lists every destination type, in the order the UI's "Add destination" menu shows them.
// Adding a type = one entry here plus its implementation.
var Kinds = []Kind{
	{ID: "microsoft-graph", Label: "Microsoft 365 (Graph API)", Category: "mail", SecretKeys: []string{"clientSecret", "certificatePem", "privateKeyPem"},
		Validate: ValidateMicrosoftConfig, Build: func(r *store.DestinationRecord, c *http.Client) Destination { return NewMicrosoft(r, c) }},
	{ID: "google-smtp", Label: "Google Workspace (SMTP)", Category: "mail", SecretKeys: []string{"password", "serviceAccountJson"},
		Validate: ValidateGoogleConfig, Build: func(r *store.DestinationRecord, c *http.Client) Destination { return NewGoogle(r, c) }},
	{ID: "teams-webhook", Label: "Microsoft Teams channel", Category: "chat", SecretKeys: []string{"webhookUrl"},
		Validate: ValidateTeamsConfig, Build: func(r *store.DestinationRecord, c *http.Client) Destination { return NewTeams(r, c) }},
	{ID: "slack", Label: "Slack channel", Category: "chat", SecretKeys: []string{"webhookUrl", "botToken"},
		Validate: ValidateSlackConfig, Build: func(r *store.DestinationRecord, c *http.Client) Destination { return NewSlack(r, c) }},
}

func KindByID(id string) (Kind, bool) {
	for _, k := range Kinds {
		if k.ID == id {
			return k, true
		}
	}
	return Kind{}, false
}

// KindLabels and KindCategories are for /api/meta, keeping the order of Kinds.
func KindLabels() ordered.Map {
	var m ordered.Map
	for _, k := range Kinds {
		m = m.Set(k.ID, k.Label)
	}
	return m
}

func KindCategories() ordered.Map {
	var m ordered.Map
	for _, k := range Kinds {
		m = m.Set(k.ID, k.Category)
	}
	return m
}

func Validate(kind string, config map[string]any, secrets map[string]*string, existing map[string]string) []string {
	k, ok := KindByID(kind)
	if !ok {
		return []string{"Unknown destination type"}
	}
	return k.Validate(config, secrets, existing)
}

// Registry builds destination instances and keeps them while their record is unchanged, so access tokens stay
// cached between deliveries. Editing a destination bumps UpdatedAt and gets a fresh instance (fresh token).
type Registry struct {
	store  *store.Store
	client *http.Client
	mu     sync.Mutex
	cache  map[string]Destination
}

func NewRegistry(s *store.Store, client *http.Client) *Registry {
	if client == nil {
		client = &http.Client{}
	}
	return &Registry{store: s, client: client, cache: map[string]Destination{}}
}

func (r *Registry) Build(rec *store.DestinationRecord) Destination {
	k, ok := KindByID(rec.Kind)
	if !ok {
		return nil
	}
	return k.Build(rec, r.client)
}

// Get returns the destination, or nil if it does not exist or has an unknown kind.
func (r *Registry) Get(id string) Destination {
	rec, err := r.store.GetDestination(id)
	r.mu.Lock()
	defer r.mu.Unlock()
	if err != nil || rec == nil {
		delete(r.cache, id)
		return nil
	}
	if _, ok := KindByID(rec.Kind); !ok {
		delete(r.cache, id)
		return nil
	}
	if d, ok := r.cache[id]; ok && d.Record().UpdatedAt == rec.UpdatedAt {
		return d
	}
	d := r.Build(rec)
	r.cache[id] = d
	return d
}
