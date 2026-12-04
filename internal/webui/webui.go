// Package webui embeds the public and admin user interfaces.
package webui

import "embed"

// Public contains the public landing page, CSS, and JavaScript.
//
//go:embed public/*
var Public embed.FS

// Templates contains the admin HTML templates.
//
//go:embed templates/*.html
var Templates embed.FS

// Static contains admin CSS and JavaScript.
//
//go:embed static/*
var Static embed.FS
