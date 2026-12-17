# Detection

- **Log signature:** nested `/wp/v2/batch` requests with mismatched routes and
  `author_exclude` values containing SQL syntax; bursts of `oembed_cache`
  posts.
- **Network signature:** POST batch requests with nested request arrays.
- **Host artifact:** WordPress versions 6.9.0-6.9.4 or 7.0.0-7.0.1 and new
  administrator accounts.

The reliable signal is a new admin created by an unauthenticated batch request.
