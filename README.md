# Keycloak limit user agents Authenticator

[https://please-open.it](https://please-open.it)

## Goal

This plugin intend to give a list of authorized user agents to perform an authentication on Keycloak, according to the spec RFC8252 8.12

https://datatracker.ietf.org/doc/html/rfc8252#section-8.12

## Build

```bash
mvn clean install -Drevision=26.8.4 -Djava.version=21
```

Both variables are required:

- `revision`: the Keycloak version to build against, also used as the version of the generated JAR. It must match the version of your Keycloak server.
- `java.version`: the target Java version.

Keep the `clean` goal: when only `revision` changes, Maven does not recompile the sources, so an incompatibility with the new Keycloak version would only show up at runtime.

Copy the generated JAR from the `target/` directory to the `providers/` directory of Keycloak. Restart Keycloak.

## Usage

In your authentication flow, add a new execution and search for "Filter by user agent".

In the authenticator configuration, you can define your own regular expressions to filter on :

![image.png](assets/image.png)

By default, this authenticator filters on all common browser thanks to this regular expression :

`(?i)(Firefox|Chrome|Safari|Edge|Opera)`

Keycloak returns a `400 bad request` if the user agent is not satisfied by one of regular expressions in the list.

## Tests

```bash
mvn clean test -Drevision=26.8.4 -Djava.version=21
```

The tests also run during the build. They check the default expression, the configured ones, and the refusal of a request without `User-Agent`. They also check that the classes implement the API of the Keycloak version given by `revision`.
