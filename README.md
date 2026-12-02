# Oracle A1 Retry

An AWS Lambda utility that periodically checks Oracle Cloud Infrastructure (OCI) Ampere A1 Flex capacity and attempts to launch one VM. It uses Node.js built-in cryptography and fetch for OCI API requests.

## How it works

- Discovers the availability domains in your OCI region.
- Checks capacity for these configurations in priority order: 2 OCPUs / 12 GB, 1 / 6 GB, 1 / 4 GB, 1 / 2 GB. Each requests a 50 GB boot volume.
- Tries an available or unknown configuration and rotates a direct launch probe through otherwise unavailable configurations every five-minute slot.
- Selects a standard Ubuntu 24.04 AArch64 image and requests a public IP.
- Uses retry tokens, bounded HTTP 429 backoff, and an existing-instance check. It stops on an accepted launch or a non-terminating A1 instance in the configured compartment.
- Emits structured `ORACLE_CHECK_SUMMARY` logs and optionally disables its EventBridge Scheduler schedule.

The original deployment successfully obtained a 2 OCPU / 12 GB instance in Ashburn on December 1, 2026 (US Eastern time). This repository is a sanitized copy of a recovered November 27 build with the same configuration and retry design; it has not been byte-for-byte compared with the deployed Lambda.

## Setup

1. In OCI, create or identify your compartment, subnet, API signing key, and SSH public key. Ensure the OCI user has permission to list instances, images and availability domains, request capacity reports (in the tenancy), and launch an instance with the specified network and boot volume. Use a dedicated compartment where possible.
2. Create an AWS Lambda function using a supported Node.js runtime (Node.js 22 or 24), handler `index.handler`, a timeout of 180 seconds, and reserved concurrency of 1 to avoid overlapping launches. Upload a ZIP containing only `index.mjs` and `retry.mjs` at its root. The AWS Lambda Node.js runtime includes AWS SDK v3; if your runtime does not provide the Scheduler client, package `@aws-sdk/client-scheduler` with the function.
3. Set the Lambda environment variables below. Store credentials securely and restrict access to the function and logs. Base64 is encoding, not encryption.
4. Create an EventBridge Scheduler rate schedule (for example, every five minutes) targeting the Lambda. Use a dedicated scheduler execution role with permission to invoke it. Configure retry and event age settings to avoid redundant invocations; do not run additional overlapping triggers. Set the optional schedule name and group before enabling the schedule.
5. Invoke manually to check configuration, remembering that a successful invocation can launch a real VM. Monitor CloudWatch logs for the summary and verify the VM in OCI.

| Variable | Purpose |
| --- | --- |
| OCI_USER | OCI user OCID |
| OCI_TENANCY | OCI tenancy OCID |
| OCI_FINGERPRINT | API signing key fingerprint |
| OCI_REGION | Region identifier, e.g. us-ashburn-1 |
| OCI_COMPARTMENT | Target compartment OCID |
| OCI_SUBNET | Target subnet OCID |
| OCI_SSH_PUBLIC_KEY | OpenSSH public key, not the private key |
| OCI_API_KEY_B64 | Base64 of the unencrypted RSA API signing PEM |
| OCI_A1_SCHEDULE_NAME | Optional EventBridge Scheduler name |
| OCI_A1_SCHEDULE_GROUP | Optional schedule group (default: default) |

To encode the PEM on Unix: `base64 < api.pem | tr -d '\n'`. On PowerShell: `[Convert]::ToBase64String([IO.File]::ReadAllBytes("path-to-api.pem"))`. Never commit the resulting value, a private key, or real account configuration.

### Schedule shutdown permissions

For automatic shutdown, the Lambda execution role needs `scheduler:GetSchedule` and `scheduler:UpdateSchedule` scoped to the target schedule, and `iam:PassRole` scoped to that schedule's execution role (restrict the passed-to service to `scheduler.amazonaws.com`). It also needs normal CloudWatch logging permissions. If disabling fails or no schedule is configured, disable the trigger manually. Additional external triggers are not disabled by this code.

### Important limitations

- This creates real cloud resources. Check your OCI account's free-tier eligibility, current limits, existing resource usage, public-IP and storage costs, and AWS charges before enabling. No free-tier or capacity guarantee is made.
- Capacity reports are advisory; a launch may still fail. Respect OCI rate limits and service terms.
- The existing-instance check covers the configured compartment in the region, not the entire tenancy. It also stops for stopped A1 instances. Do not use this to provision multiple VMs.
- A launch acceptance is not confirmation that the VM is running. Verify the instance in the OCI console.
- A network error during launch can be ambiguous. Check OCI before restarting; concurrency of 1 and the existing-instance guard reduce duplicate risk but do not eliminate it.

## Tests

Run locally with Node.js 22 or newer:

```sh
node --test test.mjs
```

Tests use mocked API clients and generated test keys; they do not provision cloud resources.
