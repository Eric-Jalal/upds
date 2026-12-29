# The documentation site

A static site that shows how UPDS works, with figures drawn from data and with the tool's own
output. It is built by a small Go program and has no other dependency.

```bash
go run ./site/gen                          # writes site/dist
go run ./site/gen -serve 127.0.0.1:8787    # builds, then serves it with clean URLs
go test ./site/...                         # builds the site and checks its numbers
```

## How it is put together

| Path | What |
|---|---|
| `gen/` | The generator: page templates in, HTML out. Figures are drawn here as inline SVG. |
| `pages/` | One template per page. `layout.html` is the frame around them. |
| `data/facts.json` | Every number the pages quote, each with where it comes from. |
| `data/field.json` | The data behind the permission field on the front page. |
| `static/` | The stylesheet, one small script for the light and dark switch, the fonts. |
| `deploy/` | Publishes `site/dist` to Firebase Hosting. |

## Rules the build enforces

- **Every number has a source.** A page prints a number with `{{n "key"}}`, and the key must be
  in `facts.json` with a `source`. The build fails otherwise.
- **The tool is the authority.** The build runs the tool's own packages on the example plans
  and compares the result with the facts the pages quote. It also runs the grant code against a
  stand-in and records the requests, so the API calls a page lists are the calls the code makes.
- **No inline styles or scripts.** The site is served with a content policy that allows only its
  own files. A test fails on a `style` attribute.

## Rules for writing

- Say what is built and what is designed. Built means released and tested in CI.
- Nothing has been verified against a real cloud yet. Pages say so where it matters.
- A quoted fact from outside the repository is re-read at its primary source before it goes on
  a page.
- Figures use two colours with a meaning: rights that are held, and rights that are granted.

## Publishing

```bash
go run ./site/gen
FIREBASE_TOKEN=<access token> go run ./site/deploy -project <project> -site <site> [-noindex]
```

The token is read from the environment only and never printed. Its identity needs the Firebase
Hosting Admin role, and the Service Usage Consumer role when requests are counted against the
project, which a person's token requires (`-quota-project ""` leaves that out for a service
account). `-n` lists what would be sent and sends nothing.

The build writes the site next to `site/dist` and moves it into place only when every page was
built. It replaces `site/dist` only if a previous build left its marker file there, so a wrong
`-out` cannot delete anything else.

## Fonts

B612 (Copyright 2012 The B612 Project Authors) and IBM Plex Mono (Copyright 2017 IBM Corp.),
both under the SIL Open Font License 1.1. The licence texts are in `static/fonts/`.
