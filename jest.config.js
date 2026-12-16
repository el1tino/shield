/** Jest runs the engine as native ESM (node --experimental-vm-modules). */
export default {
  testEnvironment: 'node',
  transform: {},
  roots: ['<rootDir>/tests/unit'],
  testMatch: ['**/*.test.js'],
  collectCoverageFrom: ['src/engine/**/*.js', 'src/shared/historyModel.js', 'src/shared/alertPolicy.js', 'src/shared/alertTone.js', 'src/shared/settingsModel.js'],
  coverageDirectory: 'coverage',
  coverageReporters: ['text-summary', 'lcov'],
  // The engine is the security-critical, DOM-free core: keep it well covered.
  coverageThreshold: { global: { statements: 90, branches: 80, functions: 90, lines: 90 } },
};
