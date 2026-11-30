# Testing

## What runs

`scripts/Test-BuzzSample.ps1` is the regression check for this sample.  It

1. builds the sample (every target framework the installed SDK supports) under a stand-in application name,
2. with `-Run`, also runs the sample against a real Buzz server: it signs in with OAuth, reads the
   signed-in user and its domain, and changes nothing, and
3. checks that a copy whose `YOUR_APPLICATION_NAME` has not been replaced still refuses to run.

Run it locally with PowerShell 7 (`pwsh`):

```
pwsh -File scripts/Test-BuzzSample.ps1                # offline checks only
pwsh -File scripts/Test-BuzzSample.ps1 -Run           # also run against the server in buzz-config.json
```

## Continuous integration

`.github/workflows/test.yml` runs the same script on every push to the default branch, on every pull
request, weekly (to catch server-side changes such as API deprecations), and on demand.  It covers
.NET SDK 10 and 11, on Linux and Windows.  When the credential is there it also runs the quick start (`run-buzz-sample.sh` on Linux, `Run-BuzzSample.ps1` on Windows).  The policy is to test every supported release: add each new release to the matrix, and
drop one once it reaches end of support.

## The test credential

The run against the server needs an OAuth credential, which GitHub keeps as four secrets.  Set them once
as **organization secrets** in AgilixLabs, shared with the BuzzApiSample repositories, or per repository:

| Secret | Value |
|---|---|
| `BUZZ_TEST_SERVER_URL` | The Buzz API server, e.g. `https://backgroundapi.agilixbuzz.com` |
| `BUZZ_TEST_OAUTH_USER_ID` | The user ID of the test account |
| `BUZZ_TEST_OAUTH_KID` | The key ID the public key was registered under |
| `BUZZ_TEST_PRIVATE_KEY` | The whole private key PEM file, including the `-----BEGIN` and `-----END` lines |

The workflow writes these into a `buzz-config.json` and a key file on the runner, which are discarded with it.
When the secrets are absent (always, for pull requests from forks, which GitHub gives no secrets), the
offline checks still run and the job notes that the sample was not run against a server.

Use a **dedicated test account** with no rights beyond what the read-only sample needs, never a real
integration's key.  The OAuth setup script in BuzzApiSample-Python creates the account, generates the
key pair and registers the public key in one go (it asks for a Buzz administrator login):

```
python scripts/setup_buzz_oauth.py --key-dir <a folder outside any repository>
```

It writes `BUZZ_SERVER_URL`, `BUZZ_OAUTH_USER_ID`, `BUZZ_OAUTH_KID` and `BUZZ_PRIVATE_KEY_PATH` to its
`.env`: the first three are the secrets' values, and the fourth points at the PEM file whose contents go
in `BUZZ_TEST_PRIVATE_KEY`.  Delete the local key once it is stored.  To rotate or revoke the credential,
register a new key (or delete the old one) in Buzz and update the secrets.

These repositories are public.  GitHub gives the secrets only to workflows run from this repository,
never to pull requests from forks, and the workflow does not use `pull_request_target`, which would.
