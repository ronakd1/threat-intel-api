import { Routes, Route } from "react-router-dom"
import { LoginPage } from "./pages/LoginPage"
import { ProtectedRoute } from "./auth/ProtectedRoute"

function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        path="/*"
        element={
          <ProtectedRoute>
            <div>placeholder for the rest of the app</div>
          </ProtectedRoute>
        }
      />
    </Routes>
  )
}

export default App
