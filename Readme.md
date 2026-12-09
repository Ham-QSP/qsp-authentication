QSP Authentication application is a core module of the QSP platform. 
This application provides OAuth authentication for users. 

# Running this project
## From the sources
### Requirements
- Java 25+
- Maven
- Postgresql 17+

### Setup 
Setup the database connection. As example by environment variable:
```
SPRING_DATASOURCE_URL=jdbc:postgresql://localhost:5432/qsp
SPRING_DATASOURCE_USERNAME=qsp
SPRING_DATASOURCE_PASSWORD=qsp_password
```

### Run
Start the application with:
```shell
mvn spring-boot:run -f pom.xml
```

# Self-registration

Visitors create their own account at `/signup`: they give a callsign, an email and a password, then enter the 6-digit
code mailed to them at `/signup/verify`. The mail server is the one of the forgotten password (see below), and the
station of the new user is created in the signaling service (`qsp.signaling.*`).

Self-registration can be closed with `qsp.registration.enabled=false` (`QSP_REGISTRATION_ENABLED=false`). Nothing is
removed: the code, the settings and the pending registrations stay as they are. Every page and submission of
`/signup` (the form, the verification, the new code) then answers `403` with the message "Registration is not
possible at the moment." and a link back to the sign-in page. Nothing is created and no mail is sent, and a code
already sent can no longer be used. The "Sign up" button of the web portal leads to that message. Accounts created
by an administrator, the sign-in and the forgotten password are not affected.

Settings, with their defaults:

| Property | Default | Meaning |
|---|---|---|
| `qsp.registration.enabled` | `true` | `false` closes the self-registration (a message is shown) |
| `qsp.registration.code-ttl` | `15m` | Lifetime of a code |
| `qsp.registration.max-attempts` | `5` | Wrong codes before the registration is cancelled |
| `qsp.registration.max-sends-per-hour` | `3` | Codes per hour, per callsign and per email |
| `qsp.registration.resend-interval` | `60s` | Minimum delay between two sends for one registration |
| `qsp.registration.retention` | `24h` | Age after which registrations and send history are purged |

# Forgotten password

The login page links to `/password/forgot`. The user gives their callsign and, if the account is enabled and has a
validated email, a 6-digit code is mailed to it. The code and a new password are then entered on the next page.
Nothing tells an existing account from an unknown one. The mail server is configured with the standard Spring
properties (`SPRING_MAIL_HOST`, `SPRING_MAIL_PORT`, `SPRING_MAIL_USERNAME`, `SPRING_MAIL_PASSWORD`) and the sender
with `qsp.mail.from`; it is the same one as for the self-registration.

Settings, with their defaults:

| Property | Default | Meaning |
|---|---|---|
| `qsp.password-reset.code-ttl` | `15m` | Lifetime of a code |
| `qsp.password-reset.max-attempts` | `5` | Wrong codes before the request is cancelled |
| `qsp.password-reset.max-sends-per-hour` | `3` | Codes per hour, per callsign and per email |
| `qsp.password-reset.resend-interval` | `60s` | Minimum delay between two sends for one request |
| `qsp.password-reset.retention` | `24h` | Age after which requests and send history are purged |

# Persistent OAuth2 state

By default the authorizations (and their refresh tokens), the consents and the HTTP sessions are kept in memory and
the signing key is generated at startup: everything is lost at each restart and cannot be shared between instances.
With the Valkey store they survive a restart and are shared by several instances, provided the signing keys are
configured.

| Property | Default | Meaning |
|---|---|---|
| `qsp.authorization.store` | `memory` | `memory` or `valkey` |
| `qsp.authorization.signing-keys` | none | List of Spring resource locations of the signing keys (PEM) |
| `spring.data.redis.host`, `.port`, `.password` | `localhost`, `6379`, no password | Connection to Valkey, used with the `valkey` store |
| `spring.data.redis.connect-timeout`, `.timeout` | `5s`, `2s` | Connection and command timeouts; ignored with the `memory` store |

The signing keys are Spring resource locations: a file on the disk needs the `file:` prefix
(`file:/etc/qsp/key.pem`), otherwise it is looked up on the classpath. Only an unencrypted PKCS#8 RSA PEM is read.
With the `memory` store and without any key, one is generated at startup and a warning is logged: the tokens then do not
survive a restart. With the `valkey` store at least one key is required: the startup fails otherwise, since each
instance and each restart would sign with its own key and the other instances would reject its tokens. The active key id
is logged at startup (`Signing with key <kid>, publishing N key(s)`). Keys of fewer than 2048 bits are refused.
If Valkey settings (`spring.data.redis.host`, `.port`, `.password`) are given with the `memory` store, a warning says
they are ignored.
As environment variables, a list is written with an index (`QSP_AUTHORIZATION_SIGNINGKEYS_0`,
`QSP_AUTHORIZATION_SIGNINGKEYS_1`, ...) or on one line separated by commas (`QSP_AUTHORIZATION_SIGNINGKEYS`).

## Creating a key

```shell
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:3072 -out key.pem
```

The output is PKCS#8 (`-----BEGIN PRIVATE KEY-----`). Keep the file secret.

## Rotating the key

The first key of the list signs the new tokens; all the keys of the list are published and verify the tokens.

With several instances a rolling restart must never let an instance sign with a key the others do not publish yet, so
the rotation takes two deployments:

1. Create a new key and append it LAST in `qsp.authorization.signing-keys`. Deploy to ALL the instances: every instance
   now publishes the new key, the old one still signs.
2. Once all the instances run step 1, move the new key FIRST and deploy again: the new key signs from now on.
3. Remove the old key once the access tokens and the ID tokens it signed have expired (the access-token lifetime is a
   few minutes). Waiting for the lifetime of the refresh tokens is not needed: they are opaque and do not depend on
   the key.

## What is stored in Valkey

| Content | Key prefix |
|---|---|
| Authorizations (codes and tokens) | `qsp:authz:` |
| Consents | `qsp:consent:` |
| Consents of one user (the set of their consent keys) | `qsp:consent-users:` |
| HTTP sessions | `qsp:session` |

An authorization that holds no expiring token yet, such as one waiting for the user's consent, expires after 10 minutes,
in both modes (the stock service kept it forever). A consent page left open longer fails when the user accepts, and the
authorization request has to be started again.

## Revocation

When a user is disabled, deleted or changes their password (by themselves, by an administrator or through the
forgotten password flow), their authorizations are removed, so their refresh tokens are refused. With the Valkey store
their login sessions are ended too. The consents are removed only when the user is deleted. If the revocation fails, an
error is logged at ERROR level and the change still goes through; the check made at each refresh by
`CurrentUserTokenCustomizer` still refuses the tokens of a disabled or deleted user.

## Operational notes

- The indexed session store runs `CONFIG SET notify-keyspace-events` at startup: Valkey must allow the `CONFIG`
  command. On a locked-down server, configure the events on the server and declare a `ConfigureRedisAction.NO_OP` bean.
- Switching to the Valkey store changes the session cookie from `JSESSIONID` to `SESSION`: the users are logged out once
  at the switch.
- The sessions are read back from Valkey with the Java deserialization: Valkey must be reachable only by the
  application (internal network and a password).
- With the Valkey store the session timeout is fixed at 30 minutes.
- The sessions are serialized with the JDK serialization. After a Spring Security upgrade that changes the serialization,
  flush `qsp:session:*`.
- A refresh in flight at the moment of a revocation can bring its authorization back once. The next refresh is refused
  by `CurrentUserTokenCustomizer` and an access token lives only a few minutes.

## Local development

```shell
docker run -d --name qsp-valkey-local -p 127.0.0.1:6379:6379 --restart unless-stopped valkey/valkey:9-alpine valkey-server --requirepass localvalkey --appendonly yes
```

and in `local.env`:

```
QSP_AUTHORIZATION_STORE=valkey
QSP_AUTHORIZATION_SIGNINGKEYS_0=file:/path/to/key.pem
SPRING_DATA_REDIS_HOST=localhost
SPRING_DATA_REDIS_PORT=6379
SPRING_DATA_REDIS_PASSWORD=localvalkey
```

# CI/CD pipeline

The GitHub Actions workflow is defined in `.github/workflows/ci.yaml`.

## Continuous integration

On pull requests targeting `main`, and on pushes to `main` or `ciTest`, the pipeline:

- checks out the sources;
- installs Temurin JDK 25;
- runs Maven verification with `./mvnw --batch-mode --update-snapshots verify`;
- uploads the generated JAR as a workflow artifact.

On pushes to `main`, after the Maven build succeeds, the pipeline also builds and pushes the Docker image:

```text
f4fez/qsp-authentication-server:latest
```

## Release pipeline

Releases are started manually from GitHub Actions with the `Authentication server CI` workflow and the `Run workflow` button on the `main` branch.

The release job:

- configures Git for the GitHub Actions bot;
- runs the Maven Release Plugin with `release:prepare release:perform`;
- updates the project version for the release, commits the next `-SNAPSHOT` version, and creates a Git tag named `v<version>`;
- creates a GitHub Release from the generated tag;
- attaches the generated JAR to the GitHub Release;
- builds and pushes Docker images tagged with the released version and `latest`.

The Docker images pushed during a release are:

```text
f4fez/qsp-authentication-server:<version>
f4fez/qsp-authentication-server:latest
```

## How to create a release

1. Go to the repository on GitHub.
2. Open `Actions`.
3. Select `Authentication server CI`.
4. Click `Run workflow`.
5. Select the `main` branch.
6. Optionally set:
   - `release_version`, for example `1.0.0`;
   - `development_version`, for example `1.0.1-SNAPSHOT`.
7. Start the workflow.

If no version is provided, the Maven Release Plugin uses the current project version without `-SNAPSHOT` as the release version and computes the next development version.

The pipeline requires the following repository secrets to push the Docker image:

```text
DOCKER_HUB_USERNAME
DOCKER_HUB_TOKEN
```

The repository must also allow `GITHUB_TOKEN` to push the release commits and Git tag, and to create the GitHub Release.
