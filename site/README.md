# Knocklane site

The launch page is independent of the Go pilot. It has no login, tracking, data
bindings, or backend calls. The illustrated exchanges use sample text, not real requests. The two examples
play continuously on one CSS timeline, dissolving on the same backdrop. The
footer offers a pause, and reduced-motion visitors start with a still. The page states that hosted Dot messaging is not live.

## Preview

From the repository root:

```sh
python3 -m http.server 8787 --bind 127.0.0.1 --directory site/public
```

## Cloudflare release

Run `node site/build.mjs > /tmp/knocklane-site-worker.mjs`. This packages the static
files and their headers into a small, dependency-free Worker module. Upload the
module to the `knocklane-site` Worker and use its Custom Domain `knocklane.dev`.
Verify the deployed assets, response headers, HTTPS, and that unknown routes
return 404. Retain the previous Worker version on subsequent releases for rollback.

The first release uses the [Worker script upload API](https://developers.cloudflare.com/api/resources/workers/subresources/scripts/methods/update/).
The static asset upload API requires a different, per-upload bearer that the
connected API cannot supply. For Git-driven releases, use [Workers Builds](https://developers.cloudflare.com/workers/ci-cd/builds/configuration/) with
`site` as the project root, `public` as the asset directory, and changes under
`site/**` as the build trigger. Keep such a deployment tied to the same source.
Git auto-deploy is not configured by this repository.

Keep the authenticated owner and MCP service on a separate hostname when it is
ready for a private test. Do not proxy the existing loopback-only pilot.
