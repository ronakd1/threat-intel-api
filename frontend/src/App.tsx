import { Routes, Route } from "react-router-dom"
import { LoginPage } from "./pages/LoginPage"
import { AlertsPage } from "./pages/AlertsPage"
import { ProtectedRoute } from "./auth/ProtectedRoute"
import { Layout } from "./components/Layout"

function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        element={
          <ProtectedRoute>
            <Layout />
          </ProtectedRoute>
        }
      >
        <Route path="/alerts" element={<AlertsPage />} />
      </Route>
    </Routes>
  )
}

export default App
