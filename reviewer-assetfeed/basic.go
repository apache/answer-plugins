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
	"embed"
	"encoding/json"
	"strconv"
	"strings"
	"sync"

	"github.com/apache/answer-plugins/reviewer-assetfeed/i18n"
	"github.com/apache/answer-plugins/util"
	"github.com/apache/answer/plugin"
	myI18n "github.com/segmentfault/pacman/i18n"
	"github.com/segmentfault/pacman/log"
)

//go:embed  info.yaml
var Info embed.FS

type Reviewer struct {
	mu     sync.RWMutex
	Config *ReviewerConfig
}

type ReviewerConfig struct {
	APIKey    string `json:"api_key"`
	Threshold string `json:"threshold"`
}

func init() {
	plugin.Register(&Reviewer{
		Config: &ReviewerConfig{},
	})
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
	result = &plugin.ReviewResult{Approved: true}
	// Only questions and answers are checked, not comments.
	if content.ObjectType != "question" && content.ObjectType != "answer" {
		return result
	}
	// One config snapshot per review, so the API key and threshold always belong together.
	cfg := r.snapshot()
	if len(cfg.APIKey) == 0 {
		return result
	}
	// If the author is admin or moderator, no need to review
	if content.Author.Role > 1 {
		return result
	}
	text := plainText(content.Content)
	if !shouldCheck(text) {
		return result
	}

	res, err := r.RequestDetector(text, cfg.APIKey)
	if err != nil {
		// Never block posting because the detector is unavailable.
		log.Errorf("request AssetFeed AI detector failed: %v", err)
		return result
	}
	if !isAIWritten(res, cfg.threshold()) {
		return result
	}
	return &plugin.ReviewResult{
		Approved:     false,
		ReviewStatus: plugin.ReviewStatusNeedReview,
		Reason:       plugin.TranslateWithData(myI18n.Language(content.Language), i18n.CommentNeedReview, nil),
	}
}

func (r *Reviewer) ConfigFields() []plugin.ConfigField {
	cfg := r.snapshot()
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
			Value: cfg.APIKey,
		},
		{
			Name:        "threshold",
			Type:        plugin.ConfigTypeInput,
			Title:       plugin.MakeTranslator(i18n.ConfigThresholdTitle),
			Description: plugin.MakeTranslator(i18n.ConfigThresholdDesc),
			Required:    false,
			UIOptions: plugin.ConfigFieldUIOptions{
				InputType: plugin.InputTypeNumber,
				Label:     plugin.MakeTranslator(i18n.ConfigThresholdLabel),
			},
			Value: cfg.Threshold,
		},
	}
}

func (r *Reviewer) ConfigReceiver(config []byte) error {
	c := &ReviewerConfig{}
	_ = json.Unmarshal(config, c)
	r.mu.Lock()
	r.Config = c
	r.mu.Unlock()
	return nil
}

// snapshot returns a copy of the current config.
func (r *Reviewer) snapshot() ReviewerConfig {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.Config == nil {
		return ReviewerConfig{}
	}
	return *r.Config
}

func (c ReviewerConfig) threshold() float64 {
	t, err := strconv.ParseFloat(strings.TrimSpace(c.Threshold), 64)
	if err != nil || t <= 0 || t > 1 {
		return defaultThreshold
	}
	return t
}
