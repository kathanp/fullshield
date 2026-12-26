# GRAPHQL-SSRF-001

**GraphQL resolver argument reaches a URL.** CWE-918. Requires `FULLSHIELD_EXPERIMENTAL_GRAPHQL=1` and `--modules graphql`.

An Apollo, GraphQL Yoga, or `graphqlHTTP` `Query` or `Mutation` resolver passes its `args` into `fetch` or an HTTP client call. A checked field, a constant, and a file that only contains the words `graphql` and `query` are not this finding. This is not an authorization check.

## Remediation

Pass a checked field or a constant. Do not pass the raw resolver argument into a URL.
