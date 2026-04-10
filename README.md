# WebGuard: AI-Powered Threat Analysis Platform

**WebGuard** is a persistent, analyst-focused threat detection and investigation platform that combines file sandbox execution, phishing URL analysis, and comprehensive investigation history into a unified workspace.

Unlike one-time scan tools, WebGuard is built for security teams that need investigation persistence, queue-aware dashboards, and historical tracking without interruption from page reloads or session loss.

---

## 🎯 Key Features

### File Sandbox Analysis
- **Queue-based execution**: Submit suspicious `.exe`, `.zip`, and other binary samples for background analysis
- **Persistent results**: Close the frontend and return later to complete verdicts with execution evidence
- **Hybrid Analysis integration**: Leverages Hybrid Analysis (Falcon Sandbox) for deep sample inspection
- **Cleanup-aware tracking**: Automatically removes file artifacts after analysis while retaining verdict metadata

### Phishing URL Detection
- **Gemini-powered analysis**: AI-backed URL classification with confidence scoring
- **Phishing signals**: Detects brand impersonation, obfuscation, risky parameters, and redirect chains
- **Immediate verdicts**: Synchronous URL analysis without queue delays
- **Analyst-grade signals**: Historical IP data, WHOIS context, and suspicious TLD detection

### Operations Dashboard
- **Real-time queue status**: Track queued, processing, completed, and failed scans at a glance
- **Investigation history**: Browse all scans with timestamps, verdicts, and confidence levels
- **Session persistence**: Re-login and continue from the same investigation state
- **Guest trial support**: Test-drive the platform with one-time guest access (IP-based rate limiting)

### Authentication & Access Control
- **Account-based workflow**: User registration, login, and JWT session management
- **Guest trial mode**: Limited free access for unauthenticated users
- **Trial tokens**: Share analysis results with time-limited guest tokens
- **Session restoration**: Automatic re-authentication on frontend reload

---

## 🏗️ Architecture

### Three-Tier Design

```
Frontend (React/Next.js)
    ↓ HTTP/REST API
Backend (Express.js + Node.js)
    ↓ Queue Processing + Database
Data Layer (MongoDB)
    + Docker Sandbox (File Analysis)
    + Hybrid Analysis API (External Sandbox)
    + Google Gemini API (AI Analysis)
```

### Core Components

| Layer | Technology | Responsibility |
|-------|-----------|-----------------|
| **Frontend** | Next.js 15, React 19 | User interface, authentication UI, scan forms, dashboard |
| **Backend** | Express.js 5, Node.js | REST API, queue management, service orchestration |
| **Database** | MongoDB | User accounts, scan records, analysis results |
| **File Analysis** | Hybrid Analysis API | Malware detection, behavioral analysis, execution sandbox |
| **URL Analysis** | Google Gemini API | AI-powered threat classification, confidence scoring |
| **Queue System** | In-memory queue (Node.js) | File scan job scheduling and sequencing |

---

## 🛠️ Tech Stack

### Backend
- **Runtime**: Node.js
- **Framework**: Express.js 5.x
- **Database**: MongoDB (mongoose ODM)
- **File Upload**: Multer
- **Authentication**: JWT
- **External APIs**:
  - Google Gemini (@google/genai) for URL analysis
  - Hybrid Analysis API for file sandboxing
- **Utilities**: dotenv for environment management

### Frontend
- **Framework**: Next.js 15 (React 19)
- **Styling**: CSS Modules + Global CSS
- **State Management**: React Context API (Auth Provider)
- **Deployment**: Next.js Server-Side Rendering (SSR)

---

## 📦 Installation & Setup

### Prerequisites
- Node.js 18+ (for both frontend and backend)
- MongoDB instance running locally or remote
- Google Gemini API key
- Hybrid Analysis API credentials (optional, for file analysis)
- Docker (optional, for sandboxed file execution)

### Backend Setup

1. **Install dependencies**:
   ```bash
   cd backend
   npm install
   ```

2. **Configure environment variables**:
   Create a `.env` file in the `backend` directory:
   ```env
   PORT=5000
   MONGODB_URI=mongodb://localhost:27017/webguard
   JWT_SECRET=your-super-secret-key-change-in-production
   JWT_EXPIRY_SECONDS=604800

   # Frontend CORS
   FRONTEND_ORIGIN=http://localhost:3000

   # Google Gemini API
   GOOGLE_API_KEY=your-google-api-key

   # File upload settings
   UPLOAD_MAX_FILE_SIZE_MB=100
   SANDBOX_TIMEOUT_SECONDS=120

   # Hybrid Analysis (optional)
   HYBRID_ANALYSIS_API_KEY=your-hybrid-analysis-key
   HYBRID_ANALYSIS_API_URL=https://hybrid-analysis.com/api/v2
   HYBRID_ANALYSIS_ENVIRONMENT_ID=160
   HYBRID_ANALYSIS_POLL_INTERVAL_MS=5000
   HYBRID_ANALYSIS_POLL_TIMEOUT_SECONDS=300
   ```

3. **Start the backend**:
   ```bash
   # Development (with auto-reload)
   npm run dev

   # Production
   npm start
   ```

   Backend will run on `http://localhost:5000` by default.

### Frontend Setup

1. **Install dependencies**:
   ```bash
   cd frontend
   npm install
   ```

2. **Configure environment variables**:
   Create a `.env.local` file in the `frontend` directory:
   ```env
   NEXT_PUBLIC_API_URL=http://localhost:5000
   ```

3. **Start the frontend**:
   ```bash
   # Development
   npm run dev

   # Production build and start
   npm run build
   npm start
   ```

   Frontend will run on `http://localhost:3000` by default.

---

## 🔌 API Endpoints

### Authentication

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| POST | `/api/auth/register` | Register new user account | None |
| POST | `/api/auth/login` | Login and receive JWT token | None |
| GET | `/api/auth/me` | Get current user profile | Required |

**Register Request**:
```json
{
  "username": "analyst@company.com",
  "password": "secure-password"
}
```

**Login Request**:
```json
{
  "username": "analyst@company.com",
  "password": "secure-password"
}
```

### URL Analysis

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| POST | `/api/analyze/url` | Analyze URL for phishing/threats | Optional |

**URL Analysis Request**:
```json
{
  "url": "https://example.com/suspicious-page"
}
```

**URL Analysis Response**:
```json
{
  "scan": {
    "id": "uuid",
    "type": "url",
    "status": "completed",
    "category": "Phishing URL Analysis",
    "title": "example.com",
    "target": "https://example.com/suspicious-page",
    "verdict": "phishing",
    "confidence": 0.95,
    "summary": "AI analysis summary",
    "details": { ... },
    "createdAt": "2026-04-10T12:00:00Z",
    "completedAt": "2026-04-10T12:00:05Z"
  }
}
```

### File Analysis

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| POST | `/api/analyze/file` | Submit file for sandbox analysis | Optional |
| GET | `/api/scans/:scanId` | Get scan details | Required |

**File Analysis Request** (multipart/form-data):
```
file: <binary file>
```

**File Analysis Response** (202 Accepted):
```json
{
  "scan": {
    "id": "uuid",
    "type": "file",
    "status": "queued",
    "category": "Malware Analysis",
    "title": "sample.exe",
    "target": "/path/to/uploaded/file",
    "verdict": null,
    "confidence": null,
    "summary": null,
    "createdAt": "2026-04-10T12:00:00Z",
    "completedAt": null
  }
}
```

### Dashboard & History

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| GET | `/api/dashboard/summary` | Get dashboard overview stats | Required |
| GET | `/api/scans` | List user's scan history (limit max 100) | Required |
| GET | `/api/scans/:scanId` | Get single scan details | Required |

**Dashboard Response**:
```json
{
  "dashboard": {
    "totalScans": 42,
    "activeScans": 3,
    "completedScans": 39,
    "failedScans": 0,
    "recentScans": [ ... ]
  }
}
```

### Guest Trial Access

| Method | Endpoint | Description | Auth |
|--------|----------|-------------|------|
| GET | `/api/trial/scans/:scanId` | Retrieve guest trial scan | Token |

**Query Parameters**:
```
?token=<trial-access-token>
```

Or use header:
```
X-Trial-Access-Token: <trial-access-token>
```

---

## 📋 Frontend Structure

```
frontend/
├── app/
│   ├── layout.jsx              # Root layout with AppShell
│   ├── page.jsx                # Marketing homepage + trial workspace
│   ├── login/
│   │   └── page.jsx            # Login form
│   ├── register/
│   │   └── page.jsx            # Registration form
│   ├── dashboard/
│   │   └── page.jsx            # Authenticated dashboard
│   └── globals.css             # Global styles
├── components/
│   ├── app-shell.jsx           # Navigation and layout wrapper
│   ├── auth-provider.jsx       # Context provider for authentication state
│   ├── dashboard-overview.jsx  # Summary statistics and recent activity
│   ├── file-analysis-form.jsx  # File upload and analysis interface
│   ├── scan-table.jsx          # Scan history list display
│   ├── trial-workspace.jsx     # Guest trial interface
│   ├── url-analysis-form.jsx   # URL analysis input
│   ├── risk-badge.jsx          # Verdict status badge
│   ├── status-badge.jsx        # Scan status indicator
│   └── loading-panel.jsx       # Loading spinner component
└── lib/
    └── (utility functions)
```

---

## 🗄️ Backend Structure

```
backend/
├── index.js                    # Entry point (database connection, queue bootstrap)
├── package.json
├── src/
│   ├── app.js                  # Express app factory with all routes
│   ├── config.js               # Environment configuration
│   ├── lib/
│   │   ├── database.js         # MongoDB connection
│   │   ├── http.js             # HTTP response helpers
│   │   └── hybrid-analysis-upload.js  # File validation
│   ├── middleware/
│   │   └── authenticate.js     # JWT validation middleware
│   ├── models/
│   │   ├── user.js             # User schema
│   │   ├── scan.js             # Scan record schema
│   │   └── guest-trial.js      # Guest trial tracking
│   ├── services/
│   │   ├── user-service.js     # User registration, login
│   │   ├── scan-service.js     # Scan record creation and retrieval
│   │   ├── file-analysis-service.js    # File upload handling
│   │   ├── url-analysis-service.js     # Gemini URL analysis
│   │   ├── file-scan-queue-service.js  # Queue management
│   │   ├── guest-trial-service.js      # Guest access tracking
│   │   └── dashboard-service.js        # Dashboard statistics
│   └── data/
│       └── (empty fixture or seed data)
└── test/
    ├── auth.test.js
    ├── file-analysis.test.js
    └── url-analysis.test.js
```

---

## 🚀 Running Tests

```bash
cd backend
npm test
```

Tests use Node's built-in test runner (`node --test`). Test files are in the `test/` directory.

---

## 🔐 Security Features

- **JWT-based sessions**: Stateless authentication with expiring tokens
- **CORS protection**: Frontend origin validation
- **Security headers**: X-Content-Type-Options, X-Frame-Options, Permissions-Policy
- **File upload validation**: Extension checking, size limits, file type filtering
- **Rate limiting**: IP-based guest trial limits
- **Artifact cleanup**: Uploaded files deleted after analysis completion
- **Input sanitization**: HTTP error handling, email validation

---

## 🎯 Workflow Example

### For Authenticated Users

1. User registers or logs in at `/register` or `/login`
2. Dashboard at `/dashboard` shows scan history and queue status
3. Submit file via `FileAnalysisForm` or URL via `UrlAnalysisForm`
4. Backend queues file analysis or synchronously analyzes URL
5. Results appear in scan list with updateable status
6. Close browser, re-login, and view completed analysis from history

### For Guest Trial Users

1. Visit home page without authentication
2. `TrialWorkspace` component offers file or URL analysis
3. IP-based rate limit enforced (typically 5 free uses)
4. Single-use trial token issued for result access
5. Results persist for 24 hours without account creation

---

## 📊 Database Schema

### Users Collection
```javascript
{
  _id: ObjectId,
  username: String (unique, lowercase),
  email: String (unique),
  passwordHash: String (bcrypt hashed),
  name: String,
  createdAt: Date,
  updatedAt: Date
}
```

### Scans Collection
```javascript
{
  _id: ObjectId,
  userId: ObjectId (optional, null for guest trials),
  type: String ('file' | 'url'),
  status: String ('queued' | 'processing' | 'completed' | 'failed'),
  category: String,
  title: String,
  target: String,
  verdict: String (optional),
  confidence: Number (0-1, optional),
  summary: String,
  details: Object,
  startedAt: Date,
  completedAt: Date,
  createdAt: Date,
  error: String (optional)
}
```

### Guest Trials Collection
```javascript
{
  _id: ObjectId,
  ipHash: String,
  scanIds: [ObjectId],
  accessTokens: [String],
  count: Number,
  expiresAt: Date,
  createdAt: Date
}
```

---

## 🌍 Environment Configuration

### Backend Variables
- `PORT`: API server port (default: 5000)
- `MONGODB_URI`: MongoDB connection string
- `JWT_SECRET`: Secret key for token signing (⚠️ **MUST change in production**)
- `JWT_EXPIRY_SECONDS`: Token expiration time (default: 7 days)
- `FRONTEND_ORIGIN`: Comma-separated CORS origins
- `GOOGLE_API_KEY`: Google Gemini API key
- `UPLOAD_MAX_FILE_SIZE_MB`: Max file size (default: 100 MB)
- `SANDBOX_TIMEOUT_SECONDS`: Analysis timeout (default: 120s)
- `HYBRID_ANALYSIS_API_KEY`: API credentials for Falcon Sandbox
- `HYBRID_ANALYSIS_ENVIRONMENT_ID`: Sandbox environment ID
- `HYBRID_ANALYSIS_POLL_INTERVAL_MS`: Queue polling interval
- `HYBRID_ANALYSIS_POLL_TIMEOUT_SECONDS`: Max wait for results

### Frontend Variables
- `NEXT_PUBLIC_API_URL`: Backend API endpoint

---

## 📝 Development Notes

### Adding a New Endpoint

1. Create a service function in `backend/src/services/`
2. Add route handler in `backend/src/app.js`
3. Apply middleware as needed (authentication, guest trial limits)
4. Create frontend component in `frontend/components/`
5. Wire component in appropriate page (`app/page.jsx`, `app/dashboard/page.jsx`, etc.)

### Extending Analysis

- **URL Analysis**: Modify `backend/src/services/url-analysis-service.js` for new Gemini prompts
- **File Analysis**: Extend `backend/src/services/file-scan-queue-service.js` for new sandboxes
- **Dashboard**: Update `backend/src/services/dashboard-service.js` for new statistics

---

## 🤝 Contributing

1. Create a feature branch from `main`
2. Make changes and test locally (`npm run dev`)
3. Run tests: `npm test`
4. Submit a pull request with clear description

---

## 📄 License

ISC License - See project repository for details.

---

## 🆘 Troubleshooting

### Backend won't connect to MongoDB
- Ensure MongoDB is running: `mongod`
- Check `MONGODB_URI` environment variable
- Verify connection string format: `mongodb://[user:password@]host:port/dbname`

### Frontend can't reach backend
- Verify backend is running on configured port
- Check `NEXT_PUBLIC_API_URL` matches backend URL
- Confirm CORS origin in `FRONTEND_ORIGIN` environment variable

### Guest trial rate limit hit
- IP-based limit resets after 24 hours
- Use a different network or create account for unlimited access

### File analysis stuck in "queued"
- Check backend logs for queue processing errors
- Verify Hybrid Analysis API credentials if configured
- Ensure Docker daemon is running (if using local sandbox)

### JWT token expiration
- Token automatically refreshed on `/api/auth/me` call
- Clear browser storage and re-login if session lost
- Adjust `JWT_EXPIRY_SECONDS` in backend config
