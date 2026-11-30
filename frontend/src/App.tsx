import { Routes, Route } from "react-router-dom"
import { LoginPage } from "./pages/LoginPage"
import { IndexRedirect } from "./pages/IndexRedirect"
import { AlertsPage } from "./pages/AlertsPage"
import { AlertDetailPage } from "./pages/AlertDetailPage"
import { IndicatorsPage } from "./pages/IndicatorsPage"
import { IndicatorDetailPage } from "./pages/IndicatorDetailPage"
import { SourcesPage } from "./pages/SourcesPage"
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
        <Route index element={<IndexRedirect />} />
        <Route path="/alerts" element={<AlertsPage />} />
        <Route path="/alerts/:id" element={<AlertDetailPage />} />
        <Route path="/indicators" element={<IndicatorsPage />} />
        <Route path="/indicators/:id" element={<IndicatorDetailPage />} />
        <Route path="/sources" element={<SourcesPage />} />
        <Route path="*" element={<p>Page not found.</p>} />
      </Route>
    </Routes>
  )
}

export default App
