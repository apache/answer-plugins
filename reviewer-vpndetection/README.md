# VPNDetection Reviewer
> Looks up the IP address each new question, answer and comment comes from with [VPNDetection](https://vpndetection.io/?utm_source=github&utm_medium=referral&utm_campaign=integration-answer), and puts the ones sent through a VPN or Tor in the review queue. Nothing is deleted automatically.

## Config
- `api_key`: VPNDetection API key, [a free one](https://app.vpndetection.io/auth/signup?utm_source=github&utm_medium=referral&utm_campaign=integration-answer) is enough
- `authors`: `new` (the default) checks only authors with no approved question or answer yet, `all` checks everyone except admins and moderators
- `tor_only`: let posts sent through a VPN pass

Only the IP address is sent to api.vpndetection.io ([terms](https://vpndetection.io/terms?utm_source=github&utm_medium=referral&utm_campaign=integration-answer), [privacy](https://vpndetection.io/privacy?utm_source=github&utm_medium=referral&utm_campaign=integration-answer)), never the post. iCloud Private Relay is not a VPN here, so those posts pass. The lookup times out after 3 seconds, and if it fails the post is published.
