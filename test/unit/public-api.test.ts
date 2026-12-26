import { describe, expect, it } from 'vitest';

import * as fullshield from '../../src/index.js';

describe('public API surface', () => {
  it('exports the library entry points', () => {
    expect(typeof fullshield.scan).toBe('function');
    expect(typeof fullshield.runScan).toBe('function');
    expect(typeof fullshield.loadConfig).toBe('function');
    expect(typeof fullshield.walkFiles).toBe('function');
    expect(typeof fullshield.renderConsoleReport).toBe('function');
    expect(typeof fullshield.renderJsonReport).toBe('function');
    expect(typeof fullshield.renderSarifReport).toBe('function');
    expect(typeof fullshield.renderMarkdownReport).toBe('function');
    expect(typeof fullshield.renderHtmlReport).toBe('function');
    expect(typeof fullshield.validateSarif21).toBe('function');
    expect(typeof fullshield.makeFindingId).toBe('function');
    expect(typeof fullshield.meetsThreshold).toBe('function');
    expect(typeof fullshield.packageVersion).toBe('function');
  });

  it('exports severity/module constants and a consistent module registry', () => {
    expect(fullshield.SEVERITIES).toEqual(['info', 'low', 'medium', 'high', 'critical']);
    expect(fullshield.MODULE_NAMES).toEqual(['deps', 'secrets', 'sast', 'config', 'agents', 'workers', 'contract', 'trpc', 'graphql']);
    // Phase-proof: the registry grows per phase but must always be consistent
    // and a subset of the known module names (was a phase-1 [] snapshot).
    expect(fullshield.IMPLEMENTED_MODULES).toEqual(fullshield.builtinModules.map((m) => m.name));
    for (const name of fullshield.IMPLEMENTED_MODULES) {
      expect(fullshield.MODULE_NAMES).toContain(name);
    }
    expect(fullshield.DEFAULT_CONFIG.failOn).toBe('high');
  });
});
