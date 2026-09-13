/** Jest runs the engine as native ESM (node --experimental-vm-modules). */
export default {
  testEnvironment: 'node',
  transform: {},
  roots: ['<rootDir>/tests/unit'],
  testMatch: ['**/*.test.js'],
  collectCoverageFrom: ['src/engine/**/*.js'],
  coverageDirectory: 'coverage',
};
