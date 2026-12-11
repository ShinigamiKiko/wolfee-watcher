//go:build intake

package main

import "net/http"

const intakeOnly = true

func registerStaticUI(*http.ServeMux) {}
