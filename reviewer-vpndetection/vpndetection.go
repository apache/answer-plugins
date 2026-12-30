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
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/netip"
	"net/url"
	"time"
)

const (
	defaultEndpoint = "https://api.vpndetection.io/"
	// A post waits for this lookup, so a slow answer is given up on early.
	defaultTimeout = 3 * time.Second
	maxAnswerSize  = 1 << 16
)

type answer struct {
	// IsVPN is a pointer because an answer without the flag is not a "no".
	IsVPN *bool `json:"is_vpn"`
	IsTor bool  `json:"is_tor"`
}

func isPublicIP(ip string) bool {
	addr, err := netip.ParseAddr(ip)
	if err != nil {
		return false
	}
	addr = addr.Unmap()
	return addr.IsGlobalUnicast() && !addr.IsPrivate()
}

func (r *Reviewer) lookup(apiKey, ip string) (vpn, tor bool, err error) {
	ctx, cancel := context.WithTimeout(context.Background(), r.timeout)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodGet, r.endpoint+url.PathEscape(ip), nil)
	if err != nil {
		return false, false, err
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+apiKey)
	req.Header.Set("User-Agent", "answer-plugins-reviewer-vpndetection")

	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		// A url.Error prints the URL, which holds the user's IP address.
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return false, false, err
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxAnswerSize))
	if err != nil {
		return false, false, err
	}
	if resp.StatusCode != http.StatusOK {
		return false, false, fmt.Errorf("status %d", resp.StatusCode)
	}

	var a answer
	if err := json.Unmarshal(body, &a); err != nil {
		return false, false, err
	}
	if a.IsVPN == nil {
		return false, a.IsTor, fmt.Errorf("the answer has no is_vpn")
	}
	return *a.IsVPN, a.IsTor, nil
}
