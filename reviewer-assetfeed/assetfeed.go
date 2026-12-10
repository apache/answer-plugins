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
	"bytes"
	"encoding/json"
	"fmt"
	"html"
	"io"
	"net/http"
	neturl "net/url"
	"os"
	"regexp"
	"strings"
	"time"
	"unicode"
)

const (
	checkURL         = "https://api.assetfeed.com/api/v1/ai-detector/checks"
	userAgent        = "AI-Detector-by-AssetFeed-Answer/1.0.0"
	minWords         = 50
	defaultThreshold = 0.7
)

var htmlTag = regexp.MustCompile(`<[^>]*>`)

// plainText turns the rendered HTML Answer passes to reviewers into plain text.
func plainText(s string) string {
	return html.UnescapeString(htmlTag.ReplaceAllString(s, " "))
}

// httpClient does not follow redirects: a redirect would carry the API key to another host.
var httpClient = &http.Client{
	Timeout: 3 * time.Second, // a slow detector must not hold up publishing
	CheckRedirect: func(*http.Request, []*http.Request) error {
		return http.ErrUseLastResponse
	},
}

type detectorResult struct {
	Status     string  `json:"status"`
	AIFraction float64 `json:"ai_fraction"`
	Verdict    string  `json:"verdict"`
}

var englishStopwords = map[string]bool{"the": true, "and": true, "of": true, "to": true, "a": true, "in": true,
	"is": true, "that": true, "it": true, "for": true, "with": true, "you": true, "this": true, "are": true, "on": true}

// shouldCheck is true for English texts of at least 50 words: almost all letters ASCII
// and a share of common English words, so French, German or Spanish text is not sent.
func shouldCheck(text string) bool {
	words := strings.Fields(text)
	if len(words) < minWords {
		return false
	}
	var letters, ascii, stop int
	for _, c := range text {
		if unicode.IsLetter(c) {
			letters++
			if c <= unicode.MaxASCII {
				ascii++
			}
		}
	}
	for _, w := range words {
		if englishStopwords[strings.ToLower(strings.Trim(w, ".,;:!?\"'()[]"))] {
			stop++
		}
	}
	return letters > 0 && float64(ascii)/float64(letters) >= 0.98 && float64(stop)/float64(len(words)) >= 0.1
}

// isAIWritten reports whether the post should be held for review.
func isAIWritten(res *detectorResult, threshold float64) bool {
	if res.Status != "ok" {
		return false
	}
	return res.AIFraction >= threshold || strings.EqualFold(res.Verdict, "AI")
}

func (r *Reviewer) RequestDetector(text, apiKey string) (*detectorResult, error) {
	url := checkURL
	// Override for a local stub or a self-hosted proxy; plain http only for localhost.
	if u := os.Getenv("ASSETFEED_DETECTOR_URL"); u != "" {
		p, err := neturl.Parse(u)
		if err != nil {
			return nil, err
		}
		local := p.Hostname() == "localhost" || p.Hostname() == "127.0.0.1" || p.Hostname() == "::1"
		if p.Scheme != "https" && !(p.Scheme == "http" && local) {
			return nil, fmt.Errorf("ASSETFEED_DETECTOR_URL must use https")
		}
		url = u
	}
	body, _ := json.Marshal(map[string]string{"text": text})
	req, err := http.NewRequest(http.MethodPost, url, bytes.NewReader(body))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("X-Api-Token", apiKey)

	resp, err := httpClient.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("unexpected status %d", resp.StatusCode)
	}

	// The API wraps the result in {"success": true, "data": {...}}.
	var wrapped struct {
		Data *detectorResult `json:"data"`
	}
	if err := json.Unmarshal(raw, &wrapped); err != nil {
		return nil, err
	}
	if wrapped.Data != nil {
		return wrapped.Data, nil
	}
	res := &detectorResult{}
	if err := json.Unmarshal(raw, res); err != nil {
		return nil, err
	}
	return res, nil
}
