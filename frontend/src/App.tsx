import { Routes, Route, Navigate } from "react-router-dom"
import { LoginPage } from "./pages/LoginPage"
import { HomePage } from "./pages/HomePage"
import { IntelligencePage } from "./pages/IntelligencePage"
import { DetectPage } from "./pages/DetectPage"
import { InvestigatePage } from "./pages/InvestigatePage"
import { LogsPage } from "./pages/LogsPage"
import { AlertsPage } from "./pages/AlertsPage"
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
        <Route index element={<Navigate to="/home" replace />} />
        <Route path="/home" element={<HomePage />} />
        <Route path="/intelligence" element={<IntelligencePage />} />
        <Route path="/detect" element={<DetectPage />} />
        <Route path="/alerts" element={<InvestigatePage />} />
        <Route path="/findings" element={<AlertsPage />} />
        <Route path="/events" element={<LogsPage />} />
        <Route path="/indicators" element={<IndicatorsPage />} />
        <Route path="/indicators/:id" element={<IndicatorDetailPage />} />
        <Route path="/sources" element={<SourcesPage />} />
        <Route path="*" element={<p>Page not found.</p>} />
      </Route>
    </Routes>
  )
}

export default App
