# VPNDetection Reviewer
> Looks up the IP address each new question, answer and comment comes from with [VPNDetection](https://vpndetection.io/), and puts the ones sent through a VPN or Tor in the review queue. Nothing is deleted automatically.

## Config
- `api_key`: VPNDetection API key, [a free one](https://app.vpndetection.io/auth/signup) is enough
- `authors`: `new` (the default) checks only authors with no approved question or answer yet, `all` checks everyone except admins and moderators
- `tor_only`: let posts sent through a VPN pass

Only the IP address is sent to api.vpndetection.io ([terms](https://vpndetection.io/terms), [privacy](https://vpndetection.io/privacy)), never the post. iCloud Private Relay is not a VPN here, so those posts pass. The lookup times out after 3 seconds, and if it fails the post is published.

## Behind a reverse proxy
Answer reads the visitor's IP address from `X-Forwarded-For`, or from `X-Real-IP` without one, so the proxy in front of it has to set it. Without that every post seems to come from the proxy, and a private address is never looked up.

Let the proxy replace the header instead of adding to it. Answer takes the first address in the list, and a visitor can send one of their own. With nginx:

```nginx
location / {
    proxy_pass http://127.0.0.1:9080;
    proxy_set_header X-Forwarded-For $remote_addr;
}
```

Behind a CDN `$remote_addr` is the CDN's address, so set nginx's `set_real_ip_from` and `real_ip_header` for it first. Answer's own port should only be reachable from the proxy.
