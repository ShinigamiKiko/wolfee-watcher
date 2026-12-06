package activity

import "time"

type Hit struct {
	Policy  string `json:"policy"`
	Binding string `json:"binding,omitempty"`
	Index   int    `json:"index"`
	Message string `json:"message"`
	Mode    string `json:"mode"`
	Alert   bool   `json:"alert"`
}
type Entry struct {
	Hit
	ID        int64     `json:"id,omitempty"`
	At        time.Time `json:"at"`
	AuditID   string    `json:"auditID"`
	Namespace string    `json:"namespace"`
	Pod       string    `json:"pod,omitempty"`
	Resource  string    `json:"resource,omitempty"`
	Name      string    `json:"name,omitempty"`
	User      string    `json:"user"`
}
type Page struct {
	Items []Entry `json:"items"`
	Total int     `json:"total"`
	Next  int64   `json:"next,omitempty"`
}

type Summary struct {
	Total int64     `json:"total"`
	Hours [24]int64 `json:"hours"`
}
