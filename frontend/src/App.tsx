import { Routes, Route } from "react-router-dom"
import { LoginPage } from "./pages/LoginPage"
import { ProtectedRoute } from "./auth/ProtectedRoute"
import { Layout } from "./components/Layout"

function App() {
  return (
    <Routes>
      <Route path="/login" element={<LoginPage />} />
      <Route
        path="/*"
        element={
          <ProtectedRoute>
            <Layout>
              <div>placeholder for the rest of the app</div>
            </Layout>
          </ProtectedRoute>
        }
      />
    </Routes>
  )
}

export default App
