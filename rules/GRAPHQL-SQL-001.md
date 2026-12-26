# GRAPHQL-SQL-001

**GraphQL resolver argument reaches SQL.** CWE-89. Requires `FULLSHIELD_EXPERIMENTAL_GRAPHQL=1` and `--modules graphql`.

An Apollo, GraphQL Yoga, or `graphqlHTTP` `Query` or `Mutation` resolver passes its `args` into `query` or `execute`. A checked field, a constant, and a file that only contains the words `graphql` and `query` are not this finding. This is not an authorization check.

## Remediation

Pass a checked field or a constant. Do not pass the raw resolver argument into SQL.
