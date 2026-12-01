/** @type {import('tailwindcss').Config} */
export default {
  content: [
    "./index.html",
    "./src/**/*.{js,ts,jsx,tsx}",
  ],
  darkMode: 'class',
  theme: {
    extend: {
      colors: {
        cyber: {
          bg: '#F8FAFC',        // Slate-50 clean canvas
          card: '#FFFFFF',      // Crisp white container
          surface: '#F1F5F9',   // Slate-100 secondary background
          border: '#E2E8F0',    // Slate-200 border
          text: '#0F172A',      // Slate-900 primary text
          muted: '#64748B',     // Slate-500 secondary text
          accent: '#2563EB',    // Vibrant Royal Blue
          accentDark: '#1D4ED8',// Deep Blue
          accentLight: '#EFF6FF', // Soft ice blue
          danger: '#EF4444',
          warning: '#F59E0B',
          success: '#10B981',
          info: '#2563EB'
        }
      }
    },
  },
  plugins: [],
}
