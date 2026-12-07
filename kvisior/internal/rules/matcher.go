package rules

import "github.com/wolfee-watcher/pkg/alerts/runtimepolicy"

type Rule = runtimepolicy.Rule
type Matcher = runtimepolicy.Matcher
type Violation = runtimepolicy.Violation

func New() *Matcher                 { return runtimepolicy.New() }
func IsBinaryExec(name string) bool { return runtimepolicy.IsBinaryExec(name) }
