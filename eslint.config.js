import js from '@eslint/js'
import globals from 'globals'
import reactHooks from 'eslint-plugin-react-hooks'
import reactRefresh from 'eslint-plugin-react-refresh'
import tseslint from 'typescript-eslint'

export default tseslint.config(
  { ignores: ['dist', 'coverage', 'node_modules'] },
  {
    files: ['**/*.{ts,tsx}'],
    extends: [js.configs.recommended, ...tseslint.configs.recommended],
    languageOptions: {
      ecmaVersion: 2022,
      globals: globals.browser,
    },
    plugins: {
      'react-hooks': reactHooks,
      'react-refresh': reactRefresh,
    },
    rules: {
      ...reactHooks.configs.recommended.rules,
      'react-refresh/only-export-components': ['warn', { allowConstantExport: true }],
    },
  },
  {
    // Computation and page logic stay independent of the UI
    files: ['src/lib/**/*.ts', 'src/state/**/*.ts'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            { group: ['react', 'react-dom', 'react/*', 'react-dom/*'], message: 'src/lib and src/state must not depend on React.' },
            { group: ['@mui/*', '@emotion/*', '@phosphor-icons/*', 'qrcode'], message: 'src/lib and src/state must not depend on UI libraries.' },
            { group: ['@/components/*', '@/hooks/*', '**/components/*', '**/hooks/*'], message: 'src/lib and src/state must not import UI code.' },
          ],
        },
      ],
    },
  },
  {
    files: ['src/lib/**/*.ts'],
    rules: {
      'no-restricted-imports': [
        'error',
        {
          patterns: [
            { group: ['react', 'react-dom', 'react/*', 'react-dom/*'], message: 'src/lib must not depend on React.' },
            { group: ['@mui/*', '@emotion/*', '@phosphor-icons/*', 'qrcode'], message: 'src/lib must not depend on UI libraries.' },
            { group: ['@/components/*', '@/hooks/*', '**/components/*', '**/hooks/*'], message: 'src/lib must not import UI code.' },
            { group: ['@/state/*', '**/state/*'], message: 'src/lib must not depend on page logic.' },
          ],
        },
      ],
    },
  },
)
