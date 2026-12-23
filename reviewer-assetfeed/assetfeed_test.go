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

package basic

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/apache/answer/plugin"
)

var longEnglish = strings.Repeat("the quick brown fox jumps over the lazy dog ", 8)

func stub(t *testing.T, status int, body string) (*Reviewer, *int) {
	calls := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		calls++
		if req.Header.Get("X-Api-Token") != "k" {
			t.Errorf("missing token header")
		}
		w.WriteHeader(status)
		_, _ = w.Write([]byte(body))
	}))
	t.Cleanup(srv.Close)
	t.Setenv("ASSETFEED_DETECTOR_URL", srv.URL)
	return &Reviewer{Config: &ReviewerConfig{APIKey: "k"}}, &calls
}

func review(r *Reviewer, text string) *plugin.ReviewResult {
	return r.Review(&plugin.ReviewContent{ObjectType: "answer", Content: text, Language: "en_US", Author: plugin.ReviewContentAuthor{Role: 1}})
}

func TestReview(t *testing.T) {
	ai := `{"success":true,"data":{"status":"ok","ai_fraction":0.9,"verdict":"AI"}}`
	human := `{"status":"ok","ai_fraction":0.1,"verdict":"HUMAN"}`
	cases := []struct {
		name   string
		status int
		body   string
		text   string
		hold   bool
		called int
	}{
		{"ai wrapped", 200, ai, longEnglish, true, 1},
		{"human flat", 200, human, longEnglish, false, 1},
		{"share over threshold", 200, `{"status":"ok","ai_fraction":0.75,"verdict":"HUMAN"}`, longEnglish, true, 1},
		{"share under threshold", 200, `{"status":"ok","ai_fraction":0.69,"verdict":"MIXED"}`, longEnglish, false, 1},
		{"short text skipped", 200, ai, "too short", false, 0},
		{"french skipped", 200, ai, strings.Repeat("ceci est un texte français assez long pour la vérification des règles ", 8), false, 0},
		{"non-English skipped", 200, ai, strings.Repeat("это русский текст для проверки ", 12), false, 0},
		{"api error passes", 500, "oops", longEnglish, false, 1},
		{"bad json passes", 200, "not json", longEnglish, false, 1},
		{"too_short status passes", 200, `{"status":"too_short"}`, longEnglish, false, 1},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			r, calls := stub(t, c.status, c.body)
			res := review(r, c.text)
			if res.Approved == c.hold {
				t.Fatalf("approved=%v, want hold=%v", res.Approved, c.hold)
			}
			if c.hold && res.ReviewStatus != plugin.ReviewStatusNeedReview {
				t.Fatalf("status %v", res.ReviewStatus)
			}
			if *calls != c.called {
				t.Fatalf("calls=%d want %d", *calls, c.called)
			}
		})
	}
}

func TestCommentSkipped(t *testing.T) {
	r, calls := stub(t, 200, `{"status":"ok","ai_fraction":1,"verdict":"AI"}`)
	c := &plugin.ReviewContent{ObjectType: "comment", Content: longEnglish}
	if !r.Review(c).Approved || *calls != 0 {
		t.Fatal("comments must not be checked")
	}
}

func TestTimeoutPublishes(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		select {
		case <-req.Context().Done():
		case <-time.After(2 * time.Second):
		}
	}))
	t.Cleanup(srv.Close)
	t.Setenv("ASSETFEED_DETECTOR_URL", srv.URL)
	old := httpClient.Timeout
	httpClient.Timeout = 100 * time.Millisecond
	t.Cleanup(func() { httpClient.Timeout = old })
	start := time.Now()
	if res := review(&Reviewer{Config: &ReviewerConfig{APIKey: "k"}}, longEnglish); !res.Approved {
		t.Fatal("post must publish when the detector times out")
	}
	if time.Since(start) > time.Second {
		t.Fatal("review did not time out")
	}
}

func TestUnreachablePasses(t *testing.T) {
	t.Setenv("ASSETFEED_DETECTOR_URL", "http://127.0.0.1:1")
	if res := review(&Reviewer{Config: &ReviewerConfig{APIKey: "k"}}, longEnglish); !res.Approved {
		t.Fatal("must publish when the API is unreachable")
	}
}

func TestNoKeyAndAdminSkipped(t *testing.T) {
	r, calls := stub(t, 200, `{"status":"ok","ai_fraction":1,"verdict":"AI"}`)
	r.Config.APIKey = ""
	if !review(r, longEnglish).Approved {
		t.Fatal("no key must pass")
	}
	r.Config.APIKey = "k"
	admin := &plugin.ReviewContent{ObjectType: "answer", Content: longEnglish, Author: plugin.ReviewContentAuthor{Role: 2}}
	if !r.Review(admin).Approved || *calls != 0 {
		t.Fatal("admin must not be checked")
	}
}

func TestThreshold(t *testing.T) {
	r := &Reviewer{Config: &ReviewerConfig{}}
	_ = r.ConfigReceiver([]byte(`{"api_key":"secret","threshold":"0.8"}`))
	if c := r.snapshot(); c.APIKey != "secret" || c.threshold() != 0.8 {
		t.Fatalf("config not applied: %+v", r.Config)
	}
	if (ReviewerConfig{Threshold: "abc"}).threshold() != defaultThreshold {
		t.Fatal("bad threshold must fall back")
	}
}

func TestPlainText(t *testing.T) {
	if got := strings.Join(strings.Fields(plainText("<p>a &amp; b</p><p>c</p>")), " "); got != "a & b c" {
		t.Fatalf("got %q", got)
	}
}
