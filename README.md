# async blog

Jekyll site published at [blog.async.sg](https://blog.async.sg). Pushing to `main` deploys it through GitHub Actions.

## Local development

```
make install
make serve
```

Run `make` to list every target. The server listens on all interfaces by default; use `make serve HOST=127.0.0.1` to keep it local.

## Writing a post

Add `_posts/YYYY-MM-DD-my-post.md`. It is published at `/my-post.html` and listed on the homepage automatically.

```yaml
---
title: "Post title"
list_title: "Homepage title"   # optional, defaults to title
description: "One-line summary" # shown in search results and link previews
authors: [zavier]              # ids from _data/authors.yml
---
```

Reference images relative to the post, e.g. `![](../assets/img/my-post/1.png)`.

Unfinished posts go in `_drafts/my-post.md`, without a date. `make serve` shows them; the published site does not. Move the file to `_posts/` with a date to publish.

## Layout

| Path | Contents |
| --- | --- |
| `_posts/` | Posts. The page title comes from `title`, so start the body without an `# H1` |
| `_data/authors.yml` | Author profiles |
| `_layouts/`, `_includes/` | Templates and icons |
| `_sass/`, `assets/css/style.scss` | Styles. Colours, fonts and spacing are in `_sass/_tokens.scss` |
| `assets/js/` | `toc.js` (table of contents), `post.js` (progress, copy, zoom), `home.js` (logo) |
| `assets/fonts/` | Self-hosted fonts, under the SIL Open Font License |
