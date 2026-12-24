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

## Layout

| Path | Contents |
| --- | --- |
| `_posts/` | Posts |
| `_data/authors.yml` | Author profiles |
| `_layouts/`, `_includes/` | Templates and icons, on top of the `pages-themes/minimal` remote theme |
| `_sass/`, `assets/css/` | `style` (global), `post` and `home` stylesheets |
| `assets/js/toc.js` | Table of contents behaviour |
