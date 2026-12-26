import { mkdtemp, writeFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { join } from 'node:path';

import { afterEach, describe, expect, it } from 'vitest';

import { runScan } from '../../../../src/core/engine.js';
import { GRAPHQL_FLAG, scanGraphqlSources } from '../../../../src/modules/graphql/index.js';

const saved = process.env[GRAPHQL_FLAG];

afterEach(() => {
  if (saved === undefined) {delete process.env[GRAPHQL_FLAG];}
  else {process.env[GRAPHQL_FLAG] = saved;}
});

async function findings(source: string) {
  return scanGraphqlSources([{ file: 'app.js', source }]);
}

const APOLLO = "import { ApolloServer } from '@apollo/server';\n";

describe('3.12.0 graphql module', () => {
  it('flags a resolver argument that reaches SQL and stays quiet for a checked field', async () => {
    const positive = await findings(`${APOLLO}
      const resolvers = { Query: { user: (parent, args) => { db.query(args); } } };
    `);
    const negative = await findings(`${APOLLO}
      const resolvers = { Query: { user: (parent, args) => { db.query(Number(args.id)); } } };
    `);
    expect(positive.map((item) => item.ruleId)).toContain('GRAPHQL-SQL-001');
    expect(positive.map((item) => item.message)).toContain('GraphQL resolver argument reaches a SQL call.');
    expect(negative).toEqual([]);
  });

  it('flags a resolver argument that reaches a shell and stays quiet for a constant', async () => {
    const positive = await findings(`${APOLLO}
      const resolvers = { Mutation: { run: (parent, args) => { exec(args.cmd); } } };
    `);
    const negative = await findings(`${APOLLO}
      const resolvers = { Mutation: { run: (parent, args) => { exec('echo ok'); } } };
    `);
    expect(positive.map((item) => item.ruleId)).toContain('GRAPHQL-CMD-001');
    expect(positive.map((item) => item.message)).toContain('GraphQL resolver argument reaches a shell call.');
    expect(negative).toEqual([]);
  });

  it('flags a resolver argument that reaches a path and stays quiet when an allowlist rejects it', async () => {
    const positive = await findings(`${APOLLO}
      const resolvers = { Query: { file: (parent, args) => { fs.readFileSync(args.path); } } };
    `);
    const negative = await findings(`${APOLLO}
      const resolvers = { Query: { file: (parent, args) => {
        if (!allow.includes(args.path)) return;
        fs.readFileSync(args.path);
      } } };
    `);
    expect(positive.map((item) => item.ruleId)).toContain('GRAPHQL-PATH-001');
    expect(positive.map((item) => item.message)).toContain('GraphQL resolver argument reaches a path call.');
    expect(negative).toEqual([]);
  });

  it('flags a resolver argument that reaches a URL and stays quiet for a constant URL', async () => {
    const positive = await findings(`
      import { graphqlHTTP } from 'express-graphql';
      const resolvers = { Mutation: { load: (parent, args) => { fetch(args.url); } } };
    `);
    const negative = await findings(`
      import { createYoga } from 'graphql-yoga';
      const resolvers = { Mutation: { load: (parent, args) => { fetch('https://example.com'); } } };
    `);
    expect(positive.map((item) => item.ruleId)).toContain('GRAPHQL-SSRF-001');
    expect(positive.map((item) => item.message)).toContain('GraphQL resolver argument reaches a URL call.');
    expect(negative).toEqual([]);
  });

  it('follows a copied argument, a template, and a parse, and stays quiet for parseInt', async () => {
    const copied = await findings(`${APOLLO}
      const resolvers = { Query: { user: (parent, args) => {
        let sql;
        sql = args;
        db.execute(sql);
      } } };
    `);
    const unpacked = await findings(`${APOLLO}
      const resolvers = { Query: { user: (parent, args) => {
        const { sql } = args;
        db.query(sql);
      } } };
    `);
    const template = await findings(`${APOLLO}
      const resolvers = { Query: { user: (parent, args) => { db.query(\`SELECT \${args}\`); } } };
    `);
    const parsed = await findings(`${APOLLO}
      const resolvers = { Query: { user: (parent, args) => { db.query(parse(args)); } } };
    `);
    const joined = await findings(`${APOLLO}
      const resolvers = { Query: { user: (parent, args) => { db.query(args + ''); } } };
    `);
    const client = await findings(`${APOLLO}
      const resolvers = { Mutation: { load: (parent, args) => { axios.get(args.url); } } };
    `);
    const cleared = await findings(`${APOLLO}
      const resolvers = { Query: { user: (parent, args) => { db.query(parseInt(args, 10)); } } };
    `);
    const parsedConst = await findings(`${APOLLO}
      const resolvers = { Query: { user: (parent, args) => { db.query(parse('SELECT 1')); } } };
    `);
    const otherField = await findings(`${APOLLO}
      const resolvers = { Query: { file: (parent, args) => {
        if (!allow.includes(args.id)) return;
        fs.readFileSync(args.path);
      } } };
    `);
    const noReturn = await findings(`${APOLLO}
      const resolvers = { Query: { file: (parent, args) => {
        if (!allow.includes(args.path)) { allow = allow; }
        fs.readFileSync(args.path);
      } } };
    `);
    expect(copied.map((item) => item.ruleId)).toContain('GRAPHQL-SQL-001');
    expect(unpacked.map((item) => item.ruleId)).toContain('GRAPHQL-SQL-001');
    expect(template.map((item) => item.ruleId)).toContain('GRAPHQL-SQL-001');
    expect(parsed.map((item) => item.ruleId)).toContain('GRAPHQL-SQL-001');
    expect(joined.map((item) => item.ruleId)).toContain('GRAPHQL-SQL-001');
    expect(client.map((item) => item.ruleId)).toContain('GRAPHQL-SSRF-001');
    expect(cleared).toEqual([]);
    expect(parsedConst).toEqual([]);
    expect(otherField.map((item) => item.ruleId)).toContain('GRAPHQL-PATH-001');
    expect(noReturn.map((item) => item.ruleId)).toContain('GRAPHQL-PATH-001');
  });

  it('does not treat a file that only contains graphql and query as this module', async () => {
    const found = await findings(`
      const graphql = 'graphql';
      const query = 'query';
    `);
    const broken = await findings('function (');
    expect(found).toEqual([]);
    expect(broken).toEqual([]);
  });

  it('stays off the default scan and stays quiet on clean-app with the flag on', async () => {
    const dir = await mkdtemp(join(tmpdir(), 'fs-graphql-app-'));
    await writeFile(join(dir, 'app.js'), `${APOLLO}const resolvers = { Query: { user: (parent, args) => { db.query(args); } } };\n`, 'utf8');
    await writeFile(join(dir, 'package.json'), '{"name":"a","version":"1.0.0"}\n', 'utf8');
    delete process.env[GRAPHQL_FLAG];
    const off = await runScan({ cwd: dir, offline: true });
    expect(off.metadata.modulesRequested).toEqual(['deps', 'secrets', 'sast', 'config']);
    expect(off.findings.some((item) => item.ruleId.startsWith('GRAPHQL-'))).toBe(false);
    process.env[GRAPHQL_FLAG] = '1';
    const on = await runScan({ cwd: dir, modules: ['graphql'], offline: true });
    expect(on.findings.map((item) => item.ruleId)).toContain('GRAPHQL-SQL-001');
    const clean = await runScan({
      cwd: join(import.meta.dirname, '../../../fixtures/clean-app'),
      modules: ['graphql'],
      offline: true,
    });
    expect(clean.findings).toEqual([]);
  });
});
