# Detection

- **Log signature:** a `POST /guestbook` whose message contains `<script` or
  encoded `%3Cscript`, followed by later `GET /` responses.
- **Network signature:** the same raw tag appears in a stored page and in a
  subsequent response to another client.
- **Host artifact:** a template or response builder that interpolates stored
  fields without context-aware escaping.

A request containing a tag is not enough on its own: the patched target
receives it and returns escaped text.
