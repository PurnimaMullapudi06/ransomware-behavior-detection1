/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  theme: {
    extend: {
      colors: {
        navy: {
          950: '#0f172a',
          900: '#1e293b',
          850: '#334155',
          800: '#475569',
          700: '#64748b',
          600: '#94a3b8'
        },
        cyber: {
          blue: '#2563eb',
          cyan: '#0284c7',
          indigo: '#4f46e5',
          danger: '#dc2626',
          warning: '#d97706',
          success: '#059669'
        }
      }
    },
  },
  plugins: [],
}
