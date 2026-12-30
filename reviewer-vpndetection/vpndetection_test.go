/*
 * Licensed to the Apache Software Foundation (ASF) under one
 * or more contributor license agreements.  See the NOTICE file
 * distributed with this work for additional information
 * regarding copyright ownership.  The ASF licenses this file
 * to you under the Apache License, Version 2.0 (the
 * "License"); you may not use this file except in compliance
 * with the License.  You may obtain a copy of the License at
 *
 *   http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing,
 * software distributed under the License is distributed on an
 * "AS IS" BASIS, WITHOUT WARRANTIES OR CONDITIONS OF ANY
 * KIND, either express or implied.  See the License for the
 * specific language governing permissions and limitations
 * under the License.
 */

package vpndetection

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/apache/answer-plugins/reviewer-vpndetection/i18n"
	"github.com/apache/answer/plugin"
)

func serve(t *testing.T, handler http.HandlerFunc) *Reviewer {
	t.Helper()
	srv := httptest.NewServer(handler)
	t.Cleanup(srv.Close)
	r := newReviewer()
	r.endpoint = srv.URL + "/"
	return r
}

func configure(t *testing.T, r *Reviewer, config string) {
	t.Helper()
	if err := r.ConfigReceiver([]byte(config)); err != nil {
		t.Fatal(err)
	}
}

func post(ip string) *plugin.ReviewContent {
	return &plugin.ReviewContent{ObjectType: "question", IP: ip, Author: plugin.ReviewContentAuthor{Role: 1}}
}

func TestReasonToReview(t *testing.T) {
	answers := map[string]string{
		"/203.0.113.1": `{"ip":"203.0.113.1","is_vpn":true,"is_tor":false}`,
		"/203.0.113.2": `{"ip":"203.0.113.2","is_vpn":false,"is_tor":true}`,
		"/203.0.113.3": `{"ip":"203.0.113.3","is_vpn":false,"is_tor":false,"is_relay":true}`,
		"/203.0.113.4": `{"ip":"203.0.113.4","is_tor":false}`,
		"/203.0.113.5": `{"ip":"203.0.113.5","is_tor":true}`,
	}
	r := serve(t, func(w http.ResponseWriter, req *http.Request) {
		if req.Header.Get("Authorization") != "Bearer k1" || req.URL.RawQuery != "" {
			http.Error(w, `{"error":"invalid API key"}`, http.StatusUnauthorized)
			return
		}
		body, ok := answers[req.URL.Path]
		if !ok {
			t.Errorf("unexpected lookup of %s", req.URL.Path)
		}
		_, _ = w.Write([]byte(body))
	})

	for name, tc := range map[string]struct{ config, ip, want string }{
		"vpn":              {`{"api_key":"k1"}`, "203.0.113.1", i18n.CommentVPN},
		"tor":              {`{"api_key":"k1"}`, "203.0.113.2", i18n.CommentTor},
		"private relay":    {`{"api_key":"k1"}`, "203.0.113.3", ""},
		"no flag":          {`{"api_key":"k1"}`, "203.0.113.4", ""},
		"no flag, but tor": {`{"api_key":"k1"}`, "203.0.113.5", i18n.CommentTor},
		"vpn, tor only":    {`{"api_key":"k1","tor_only":true}`, "203.0.113.1", ""},
		"tor, tor only":    {`{"api_key":"k1","tor_only":true}`, "203.0.113.2", i18n.CommentTor},
		"wrong key":        {`{"api_key":"k2"}`, "203.0.113.1", ""},
		"no key":           {`{}`, "198.51.100.1", ""},
		"private address":  {`{"api_key":"k1"}`, "10.0.0.5", ""},
		"no address":       {`{"api_key":"k1"}`, "", ""},
	} {
		t.Run(name, func(t *testing.T) {
			configure(t, r, tc.config)
			if got := r.reasonToReview(post(tc.ip)); got != tc.want {
				t.Fatalf("got %q, want %q", got, tc.want)
			}
		})
	}
}

func TestAuthorsToCheck(t *testing.T) {
	r := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(`{"is_vpn":true,"is_tor":false}`))
	})
	known := post("203.0.113.1")
	known.Author.ApprovedAnswerAmount = 1
	moderator := post("203.0.113.1")
	moderator.Author.Role = 3

	configure(t, r, `{"api_key":"k1"}`)
	if got := r.reasonToReview(known); got != "" {
		t.Fatalf("an author with an approved answer was checked: %q", got)
	}
	configure(t, r, `{"api_key":"k1","authors":"all"}`)
	if got := r.reasonToReview(known); got != i18n.CommentVPN {
		t.Fatalf("got %q for everyone", got)
	}
	if got := r.reasonToReview(moderator); got != "" {
		t.Fatalf("a moderator was checked: %q", got)
	}
}

func TestSlowLookupStillPublishes(t *testing.T) {
	release := make(chan struct{})
	r := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		<-release
		_, _ = w.Write([]byte(`{"is_vpn":true}`))
	})
	defer close(release)
	r.timeout = 50 * time.Millisecond
	configure(t, r, `{"api_key":"k1"}`)

	start := time.Now()
	result := r.Review(post("203.0.113.1"))
	if !result.Approved || result.ReviewStatus != plugin.ReviewStatusApproved {
		t.Fatalf("a slow lookup held the post: %+v", result)
	}
	if waited := time.Since(start); waited > time.Second {
		t.Fatalf("the post waited %s", waited)
	}
}

func TestBrokenConfigKeepsTheOldOne(t *testing.T) {
	r := newReviewer()
	configure(t, r, `{"api_key":"k1","authors":"all","tor_only":true}`)
	want := r.getConfig()

	for _, broken := range []string{``, `{`, `{"api_key":"k2","tor_only":"yes"}`} {
		if err := r.ConfigReceiver([]byte(broken)); err == nil {
			t.Fatalf("no error for %q", broken)
		}
		if got := r.getConfig(); got != want {
			t.Fatalf("%q changed the config to %+v", broken, got)
		}
	}
}

// The errors lookup returns are logged, so none may name the user's IP address or repeat the answer.
func TestErrorsLeaveOutTheIPAddress(t *testing.T) {
	const ip = "203.0.113.1"
	refused := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		http.Error(w, `{"error":"no lookups left for `+ip+`"}`, http.StatusTooManyRequests)
	})
	garbled := serve(t, func(w http.ResponseWriter, _ *http.Request) {
		_, _ = w.Write([]byte(ip + ` is not JSON`))
	})
	hangsUp := serve(t, func(http.ResponseWriter, *http.Request) {
		panic(http.ErrAbortHandler)
	})
	unreachable := newReviewer()
	unreachable.endpoint = "http://127.0.0.1:1/"

	for name, r := range map[string]*Reviewer{
		"refused": refused, "garbled": garbled, "hangs up": hangsUp, "unreachable": unreachable,
	} {
		t.Run(name, func(t *testing.T) {
			_, _, err := r.lookup("k1", ip)
			if err == nil {
				t.Fatal("no error")
			}
			if strings.Contains(err.Error(), ip) || strings.Contains(err.Error(), "lookups left") {
				t.Fatalf("the error gives away too much: %v", err)
			}
		})
	}
}
