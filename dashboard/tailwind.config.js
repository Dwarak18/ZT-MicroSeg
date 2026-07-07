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
        // Custom color system matching the Zero-Trust segment health states
        zt: {
          trusted: '#10B981',    // Emerald green
          standard: '#3B82F6',   // Royal blue
          review: '#F59E0B',     // Amber orange
          quarantine: '#EF4444', // Red-orange
          blocked: '#7F1D1D',    // Deep dark red
          bg: '#0B0F19',         // Premium dark background
          card: '#1F2937'        // Premium card background
        }
      },
      fontFamily: {
        sans: ['Inter', 'sans-serif'],
      }
    },
  },
  plugins: [],
}
