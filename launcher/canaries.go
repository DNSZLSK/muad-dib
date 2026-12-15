package main

import (
	"encoding/base32"
	"encoding/base64"
)

var keys = []string{"GITHUB_TOKEN", "NPM_TOKEN", "AWS_ACCESS_KEY_ID", "AWS_SECRET_ACCESS_KEY", "GITLAB_TOKEN", "DOCKER_PASSWORD", "NPM_AUTH_TOKEN", "GH_TOKEN"}

func canaries() map[string]string {
	enc := func(n int) string { return base64.RawURLEncoding.EncodeToString(random(n)) }
	vals := []string{"ghp_" + enc(27), "npm_" + id(18), "AKIA" + base32.StdEncoding.EncodeToString(random(10)), base64.StdEncoding.EncodeToString(random(30)), "glpat-" + enc(15), "dckr_pat_" + enc(42), "npm_" + id(18), "ghp_" + enc(27)}
	t := map[string]string{}
	for i, k := range keys {
		t[k] = vals[i]
	}
	return t
}
