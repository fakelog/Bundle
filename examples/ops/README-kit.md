# A local kit without hand-written kit.json

Use an existing provisioned operator account and a pre-reviewed policy:
[policy example](deploy-policy.json). The local publisher pins must match
the signed inputs. Do not accept a publisher key from the same package
delivery as proof of authorship.

```sh
umask 077
mkdir ./release-review
bundle ops kit build ./release-review/KIT --policy ./policy.json -- \
  './downloads/app one.signed' './downloads/app-two.download' \
  > ./release-review/kit-report.json
bundle ops kit inspect ./release-review/KIT --policy ./policy.json --json
bundle ops deploy plan ./release-review/KIT --policy ./policy.json --json \
  > ./release-review/plan.json
# Review the plan before explicitly applying it (see the deployment guide).
```

The source names do not appear in `kit.json`. Transfer the kit together with
the corresponding policy by an authorised offline route. Do not transfer
private signing keys or copy publisher pins as a substitute for trust review.
Check the exact bytes (including kit manifest SHA-256) again on the prepared
target; do not reuse the builder's deployment plan.

For a disposable end-to-end example using synthetic packages and two isolated
XDG roots, run `bash ci/kit-smoke.sh /trusted/path/to/bundle` from the source
tree. It creates two real EROFS files and an ephemeral fixture key; it does
not run either application. See [offline deployments](../../docs/offline-deployment.md).
