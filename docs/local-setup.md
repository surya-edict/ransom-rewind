# Local setup with LocalStack

Ransom-Rewind is developed and tested against [LocalStack](https://www.localstack.cloud/),
a local AWS emulator. You do not need an AWS account to run it. Unit tests do not
need LocalStack at all; this page is for the deployment steps (Terraform, Lambda,
Step Functions and the demo).

## Requirements

| Tool | Used for | Install |
| --- | --- | --- |
| Docker | Runs the LocalStack container and the Lambda runtime | [Docker Engine](https://docs.docker.com/engine/install/) or Docker Desktop |
| Terraform | Creates the buckets, functions, rules and tables | [Install Terraform](https://developer.hashicorp.com/terraform/install) |
| AWS CLI v2 | Talks to the emulated services | [Install the AWS CLI](https://docs.aws.amazon.com/cli/latest/userguide/getting-started-install.html) |
| tflocal (`terraform-local`) | Runs Terraform against LocalStack | `python -m pip install terraform-local` |
| Python 3.11 or newer | The project code and tests | [python.org](https://www.python.org/downloads/) |

Check that they work:

```bash
docker info
terraform version
aws --version
tflocal --version
```

## Run the full demo

`make demo` starts its own clean LocalStack container and runs the whole
pipeline. It sets the environment variables itself and leaves the container
running afterwards. `make demo-clean` removes that container and its Lambda
containers. See [Local demo](../README.md#local-demo) in the README for
details. The steps below are for running the emulator by hand.

## Start LocalStack

The image is pinned to version 4.14.0. Newer images published under the
`latest` tag stop at startup with a license error unless a
`LOCALSTACK_AUTH_TOKEN` is set. Version 4.14.0 is the newest community image that
runs without an account, so do not use `latest` or `stable`.

```bash
docker run -d --name localstack \
  -p 127.0.0.1:4566:4566 \
  -v /var/run/docker.sock:/var/run/docker.sock \
  localstack/localstack:4.14.0
```

The Docker socket is mounted so that LocalStack can start Lambda functions in
their own containers.

Stop and remove it with:

```bash
docker rm -f localstack
```

Nothing is kept between runs. Stopping or restarting the container deletes every
bucket, table and function.

## Environment variables

Set these in every shell that talks to LocalStack:

```bash
export AWS_ACCESS_KEY_ID=test
export AWS_SECRET_ACCESS_KEY=test
export AWS_DEFAULT_REGION=us-east-1
export AWS_ENDPOINT_URL=http://localhost:4566
export S3_HOSTNAME=localhost
```

The credentials are placeholders; LocalStack accepts any value. The account id is
`000000000000`. `AWS_ENDPOINT_URL` sends AWS CLI calls to the emulator.
`S3_HOSTNAME=localhost` makes Terraform use path-style S3 addresses on
`localhost`. Without it, Terraform tries `s3.localhost.localstack.cloud`, which
does not resolve on every machine, and the apply can hang on the first S3 call.

## Health check

```bash
curl http://localhost:4566/_localstack/health
```

The response is a JSON object listing each service and its state. S3, Lambda,
DynamoDB, EventBridge (`events`) and Step Functions (`stepfunctions`) should be
listed as `available` or `running`.

## AWS CLI

With `AWS_ENDPOINT_URL` set, the plain `aws` command goes to LocalStack:

```bash
aws s3 mb s3://ransom-rewind-test
aws s3api put-bucket-versioning --bucket ransom-rewind-test \
  --versioning-configuration Status=Enabled
aws s3 ls
```

The `awslocal` wrapper also works, but it prints a deprecation notice on every
call, so the plain `aws` command keeps output easier to read.

## Terraform

Use `tflocal` instead of `terraform`. It writes a temporary provider override
that points every service at LocalStack, so the Terraform files themselves stay
plain AWS and can be applied to a real account without changes.

Run these in the directory that holds the Terraform files:

```bash
tflocal init
tflocal apply -var='localstack_demo=true'
tflocal destroy -var='localstack_demo=true'
```

`tflocal` also prints a deprecation notice. It still runs Terraform normally.
The explicit demo flag permits only the synthetic LocalStack account to demonstrate a
scoped synthetic writer role Deny. Never enable it for AWS; no true IAM identity
is inferred from an account-only EventBridge notification.
Add `-auto-approve` to `apply` and `destroy` to skip the confirmation prompt.

## Known limits of the emulator

These are differences from real AWS that the code and tests have to allow for.

1. **Deny statements in bucket policies are stored but not enforced.** The
   community edition does not enforce IAM. A principal that a Deny statement
   blocks can still write. Tests check the policy document, not that a write
   fails.
2. **The `requester` field in S3 events is always the account id**, never a user
   or role, because every call comes from the same caller. AWS documents its
   EventBridge requester as an account ID or service principal as well. Burst tests use
   hand-built events with different `requester` values.
3. **Copying an old version onto the same key is rejected.** A same-key
   `copy-object` from an older version fails with `InvalidRequest`; real AWS
   allows it when versioning is on. To roll back, read the old version with
   `aws s3api get-object --version-id` and write it back with `put-object`.
4. **`S3_HOSTNAME=localhost` is needed**, or Terraform can hang on the first S3
   call (see Environment variables above).
5. **Nothing persists across restarts.** After a restart, a saved
   `terraform.tfstate` refers to resources that no longer exist. Start again
   from a clean state.
6. **`list-object-versions` can return two versions with the same
   `LastModified`**, because the timestamps have one-second resolution. Pick the
   current version with `IsLatest`, not by sorting on time.
7. **Timing, IAM and KMS behaviour are not reproduced.** Real AWS latency,
   throttling, permission checks and encryption settings differ. Durations
   measured on LocalStack are emulator numbers and should be labelled that way.
8. **The first Lambda call is slow.** LocalStack downloads the runtime image on
   the first cold start, which can take 10 to 20 seconds. Later calls are fast.
