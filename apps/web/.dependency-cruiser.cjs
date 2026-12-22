/** @type {import('dependency-cruiser').IConfiguration} */
module.exports = {
  forbidden: [
    {
      name: 'no-circular',
      severity: 'error',
      comment: 'Circular dependencies are forbidden across src/.',
      from: {},
      to: {
        circular: true,
      },
    },
    {
      name: 'no-cross-feature-imports',
      severity: 'error',
      comment:
        'Features may only import from shared/, design-system/, ag-ui/, locales/, or themselves — never from another feature.',
      from: {
        path: '^src/features/([^/]+)/',
      },
      to: {
        path: '^src/features/([^/]+)/',
        pathNot: '^src/features/$1/',
      },
    },
    {
      name: 'features-no-app-imports',
      severity: 'error',
      comment: 'Features must not import from src/app/.',
      from: {
        path: '^src/features/',
      },
      to: {
        path: '^src/app/',
      },
    },
    {
      name: 'shared-stays-pure',
      severity: 'error',
      comment: 'src/shared/ must not depend on features/, app/, ag-ui/, or design-system/.',
      from: {
        path: '^src/shared/',
      },
      to: {
        path: '^src/(features|app|ag-ui|design-system)/',
      },
    },
    {
      name: 'foundation-no-feature-or-app',
      severity: 'error',
      comment: 'design-system/, ag-ui/, and locales/ must not import from features/ or app/.',
      from: {
        path: '^src/(design-system|ag-ui|locales)/',
      },
      to: {
        path: '^src/(features|app)/',
      },
    },
    {
      name: 'no-test-imports-in-prod',
      severity: 'error',
      comment: 'Production source files must not import test files or testSetup.',
      from: {
        pathNot: '(\\.test\\.tsx?$|src/testSetup\\.ts$)',
      },
      to: {
        path: '(\\.test\\.tsx?$|src/testSetup\\.ts$)',
      },
    },
  ],
  options: {
    doNotFollow: {
      path: 'node_modules',
    },
    tsPreCompilationDeps: true,
    tsConfig: {
      fileName: 'tsconfig.app.json',
    },
    enhancedResolveOptions: {
      exportsFields: ['exports'],
      conditionNames: ['import', 'require', 'node', 'default'],
    },
  },
};
