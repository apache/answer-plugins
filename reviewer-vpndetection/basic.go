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
	"embed"
	"encoding/json"
	"fmt"
	"sync"
	"time"

	"github.com/apache/answer-plugins/reviewer-vpndetection/i18n"
	"github.com/apache/answer-plugins/util"
	"github.com/apache/answer/plugin"
	myI18n "github.com/segmentfault/pacman/i18n"
	"github.com/segmentfault/pacman/log"
)

//go:embed  info.yaml
var Info embed.FS

const (
	AuthorsNew = "new"
	AuthorsAll = "all"
)

type Reviewer struct {
	mu     sync.RWMutex
	config ReviewerConfig

	endpoint string
	timeout  time.Duration
}

type ReviewerConfig struct {
	APIKey  string `json:"api_key"`
	Authors string `json:"authors"`
	TorOnly bool   `json:"tor_only"`
}

func init() {
	plugin.Register(newReviewer())
}

func newReviewer() *Reviewer {
	return &Reviewer{
		config:   ReviewerConfig{Authors: AuthorsNew},
		endpoint: defaultEndpoint,
		timeout:  defaultTimeout,
	}
}

func (r *Reviewer) Info() plugin.Info {
	info := &util.Info{}
	info.GetInfo(Info)

	return plugin.Info{
		Name:        plugin.MakeTranslator(i18n.InfoName),
		SlugName:    info.SlugName,
		Description: plugin.MakeTranslator(i18n.InfoDescription),
		Author:      info.Author,
		Version:     info.Version,
		Link:        info.Link,
	}
}

func (r *Reviewer) Review(content *plugin.ReviewContent) (result *plugin.ReviewResult) {
	result = &plugin.ReviewResult{Approved: true, ReviewStatus: plugin.ReviewStatusApproved}

	reason := r.reasonToReview(content)
	if reason == "" {
		return result
	}
	return &plugin.ReviewResult{
		Approved:     false,
		ReviewStatus: plugin.ReviewStatusNeedReview,
		Reason:       plugin.TranslateWithData(myI18n.Language(content.Language), reason, nil),
	}
}

// reasonToReview returns the i18n key of why a post needs a review, or "" when it doesn't.
func (r *Reviewer) reasonToReview(content *plugin.ReviewContent) string {
	config := r.getConfig()
	if config.APIKey == "" {
		return ""
	}
	// If the author is admin, no need to review
	if content.Author.Role > 1 {
		return ""
	}
	if config.Authors != AuthorsAll &&
		content.Author.ApprovedQuestionAmount+content.Author.ApprovedAnswerAmount > 0 {
		return ""
	}
	if !isPublicIP(content.IP) {
		return ""
	}

	vpn, tor, err := r.lookup(config.APIKey, content.IP)
	if err != nil {
		// Tor may still be known. Otherwise a failed lookup never holds a post.
		log.Errorf("VPNDetection lookup failed: %v", err)
	}
	if tor {
		return i18n.CommentTor
	}
	if vpn && !config.TorOnly {
		return i18n.CommentVPN
	}
	return ""
}

func (r *Reviewer) ConfigFields() []plugin.ConfigField {
	config := r.getConfig()
	return []plugin.ConfigField{
		{
			Name:        "api_key",
			Type:        plugin.ConfigTypeInput,
			Title:       plugin.MakeTranslator(i18n.ConfigAPIKeyTitle),
			Description: plugin.MakeTranslator(i18n.ConfigAPIKeyDescription),
			Required:    false,
			UIOptions: plugin.ConfigFieldUIOptions{
				InputType: plugin.InputTypePassword,
				Label:     plugin.MakeTranslator(i18n.ConfigAPIKeyLabel),
			},
			Value: config.APIKey,
		},
		{
			Name:      "authors",
			Type:      plugin.ConfigTypeSelect,
			Title:     plugin.MakeTranslator(i18n.ConfigAuthorsTitle),
			Required:  false,
			UIOptions: plugin.ConfigFieldUIOptions{},
			Value:     config.Authors,
			Options: []plugin.ConfigFieldOption{
				{
					Value: AuthorsNew,
					Label: plugin.MakeTranslator(i18n.ConfigAuthorsNew),
				},
				{
					Value: AuthorsAll,
					Label: plugin.MakeTranslator(i18n.ConfigAuthorsAll),
				},
			},
		},
		{
			Name:     "tor_only",
			Type:     plugin.ConfigTypeSwitch,
			Title:    plugin.MakeTranslator(i18n.ConfigTorOnlyTitle),
			Required: false,
			UIOptions: plugin.ConfigFieldUIOptions{
				Label: plugin.MakeTranslator(i18n.ConfigTorOnlyLabel),
			},
			Value: config.TorOnly,
		},
	}
}

func (r *Reviewer) ConfigReceiver(config []byte) error {
	c := ReviewerConfig{}
	if err := json.Unmarshal(config, &c); err != nil {
		return fmt.Errorf("parse the VPNDetection reviewer config: %w", err)
	}
	if c.Authors != AuthorsAll {
		c.Authors = AuthorsNew
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	r.config = c
	return nil
}

func (r *Reviewer) getConfig() ReviewerConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	return r.config
}
