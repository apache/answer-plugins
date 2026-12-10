# AssetFeed AI Detector
> Sends new questions and answers to the [AssetFeed AI detector](https://assetfeed.com/ai-content-detector) and puts the ones that read as AI-written in the review queue. Nothing is deleted automatically. Post text is sent to api.assetfeed.com; the plugin stores nothing.

## Config
- `api_key`: AssetFeed API key, from [assetfeed.com](https://assetfeed.com)
- `threshold`: hold a post when its AI share is at least this value (0 to 1, default `0.7`), or when the verdict is AI

Only questions and answers are checked, not comments. Posts under 50 words and non-English posts are not checked. The request times out after 3 seconds and the post is then published. If the API is unreachable or returns an error, the post is published and the error is logged. Posts by admins and moderators are not checked.
