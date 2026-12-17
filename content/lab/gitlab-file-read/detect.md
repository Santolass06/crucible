# Detection

- **Log signature:** API requests containing `%66iles` or mixed-encoding path
  segments, and 400 responses containing configuration fragments.
- **Network signature:** unauthenticated API reads with encoded path
  separators.
- **Host artifact:** GitLab versions before 19.3.2 and Workhorse
  `written_bytes` anomalies.

The reliable signal is local file content in an unauthenticated response.
