# Patch

The vulnerable client code writes the decoded fragment as markup:

```javascript
document.getElementById('out').innerHTML = value;
```

The patched code writes it as text:

```javascript
document.getElementById('out').textContent = value;
```

`textContent` never parses HTML, so a fragment carrying a tag or an event
handler is displayed literally. Prefer constructing DOM nodes with
`createElement` and assigning text nodes when richer markup is required.
Re-run the exploit against the patched control: `/app.js` has no `innerHTML`
sink and the marker is absent while `/` returns 200.
