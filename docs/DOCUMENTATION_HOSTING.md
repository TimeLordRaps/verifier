# Documentation hosting

The documentation site is `https://verifier-standard.com/`. The corporate site is
`https://vstd-labs.com/`. Hosting configuration is an operational state; the existence
of this guide does not establish that either site is deployed.

## One build, served at two names

`scripts/build_pages.py` produces the whole site and the Pages workflow deploys it to
`https://timelordraps.github.io/verifier/` from a commit, with
`documentation-coordinate.json` recording that commit. That deployment is the origin.

`verifier-standard.com` is served by Cloudflare **proxying that origin**, stripping the
`/verifier` path prefix. There is no second build and no second copy, so the public
domain cannot drift from the released site: it is the released site.

Every link the build emits is relative, so nothing has to be rewritten for the prefix to
disappear. Only the absolute uniform resource locator (URL) values — `rel=canonical`, `og:url`
and cross-references — name the origin host, and those are correct as written: the
origin is where the bytes live.

## Why not a GitHub Pages custom domain

Setting a custom domain on a project site makes GitHub redirect
`timelordraps.github.io/verifier/*` to that domain with a Hypertext Transfer Protocol
(HTTP) 301 status. Every published schema
`$id` is under `https://timelordraps.github.io/verifier/schemas/`, so that one setting
turns all of them into redirects. **Preserve published identifiers** below forbids it.

It is also not a DNS-only change. Twenty files name the origin host, including the
`allowed_host` gate in `scripts/check_pages_deployment.py` and `PAGES_HOST` in the Pages
workflow, which exist to stop a deployment claiming to live somewhere it does not. The
proxy needs none of them touched.

## Configure the proxy

In the Cloudflare zone for `verifier-standard.com`, with the record for the apex proxied:

```js
const HOST = "https://timelordraps.github.io";
const PREFIX = "/verifier";
const CANONICAL = "verifier-standard.com";

export default {
  async fetch(request) {
    const here = new URL(request.url);
    // A defensive name answers for the canonical one rather than serving a second copy.
    if (here.hostname !== CANONICAL) {
      here.hostname = CANONICAL;
      return Response.redirect(here.toString(), 301);
    }
    const there = new URL(HOST + PREFIX + here.pathname + here.search);
    const response = await fetch(new Request(there, request));
    const location = response.headers.get("location");
    if (!location) return response;
    // The origin redirects a directory path to its trailing-slash form by absolute
    // address. Left alone, that answer walks the visitor back to the origin host.
    const target = new URL(location, there);
    if (target.origin !== HOST || !target.pathname.startsWith(PREFIX)) return response;
    const rewritten = new Response(response.body, response);
    rewritten.headers.set(
      "location",
      here.origin + target.pathname.slice(PREFIX.length) + target.search,
    );
    return rewritten;
  },
};
```

Deploy it as the Worker `verifier-standard-proxy` and bind it to the route
`verifier-standard.com/*`. A Workers route takes precedence over the Pages project the
apex record still points at, so the cutover changes no name-server record and reverts by
deleting the route alone. The origin presents a valid certificate, so the zone stays on
SSL mode Full (strict). GitHub returns real status codes through the proxy, so a missing
path answers 404 rather than 200 with the landing page.

Bind `www.verifier-standard.com/*` to the same Worker. Without it, `www` keeps serving
whatever the Pages project last built and splits the canonical; with it, the Worker's own
first branch answers 301 to the apex, carrying the path and query across. Holding the
redirect in the Worker rather than in a dashboard rule keeps one reviewable description of
what every name does. `verifierstandard.com` and its `www` redirect to the apex at the
registrar and need no route — a repository has at most one custom domain, but a proxy has
no such limit, so additional defensive names cost nothing.

The zone also carries a **disabled** redirect rule, `Corporate defensive redirect to
vstd-labs.com`, which matches all incoming requests. Enabling it would send the whole
documentation site to the corporate site. Leave it disabled.

Retire the `verifier-standard-docs` Cloudflare Pages project once `www` no longer depends
on it. `scripts/build_docs_portal.py` built what that project served and has no other
consumer.

## Verify after any change

Check the apex and `www` for both names, deep documentation paths, the schema routes, a
path that does not exist, and the certificate. Confirm
`https://verifier-standard.com/documentation-coordinate.json` names a 40-character commit
rather than `WORKTREE`, and that `https://timelordraps.github.io/verifier/schemas/` still
answers 200 without redirecting. Browsers may retain an earlier permanent redirect; test
with a fresh request as well as an existing session.

## Preserve published identifiers

Existing schema identifiers remain under
`https://timelordraps.github.io/verifier/schemas/`. Do not rewrite those identifiers to
the new domain, or retire that serving route, as a branding change. The site also serves
schema files byte-for-byte at the proxied domain; this does not assign them new
identities.

Keep the current package's documentation metadata unchanged until the new domain is
publicly reachable and validated. Update that metadata in a later authorized release
change, rather than promising an unavailable documentation endpoint.

Publishing the public repository, deploying a build, and changing domain records are
distinct operations. Follow the maintainer's authorization for each one.

## Live state

As of 2026-09-21 the proxy is live on both names. `verifier-standard.com` serves the
released 1.5.0 build byte-for-byte from the origin, rewrites the origin's absolute
trailing-slash redirects back onto itself, and answers 404 for a path that does not exist.
`www.verifier-standard.com` answers 301 to the apex with the path and query preserved.
`verifierstandard.com` and `www.verifierstandard.com` resolve to the apex as before. The
origin still answers 200 without redirecting, so every published schema identifier
resolves unchanged.

Canonical metadata in this source tree now names `https://verifier-standard.com/`, so the
next deployment consolidates on the documentation domain. The 1.5.0 build currently being
served still names the origin in `rel=canonical`; that resolves when this tree deploys.

The `verifier-standard-docs` Pages project no longer receives traffic under either name.
Nothing points at it, so it can be retired whenever convenient.
