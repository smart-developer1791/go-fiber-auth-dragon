# 🐉 Dragon Temple 🏯

![Go](https://img.shields.io/badge/Go-1.21+-00ADD8?style=for-the-badge&logo=go&logoColor=white)
![Fiber](https://img.shields.io/badge/Fiber-v2-00ACD7?style=for-the-badge&logo=go&logoColor=white)
![SQLite](https://img.shields.io/badge/SQLite-Pure_Go-003B57?style=for-the-badge&logo=sqlite&logoColor=white)
![Tailwind](https://img.shields.io/badge/Tailwind-3.x-38B2AC?style=for-the-badge&logo=tailwind-css&logoColor=white)
![Alpine.js](https://img.shields.io/badge/Alpine.js-3.x-8BC0D0?style=for-the-badge&logo=alpine.js&logoColor=white)
![Render](https://img.shields.io/badge/Deploy%20on-Render-46E3B7?style=for-the-badge&logo=render)

✨ Immersive Chinese-themed 3D authentication system with flying dragons, floating lanterns, incense smoke, and traditional temple aesthetics. Built with Go Fiber, GORM, Pure Go SQLite, Alpine.js, and Tailwind CSS.

## ✨ Features

- 🐉 Flying animated dragon with fire breath
- 🏮 Floating red lanterns with glow effects
- 🏯 Temple silhouette background
- 🌫️ Incense smoke particles
- ✍️ Chinese calligraphy fonts
- ⚡ Real-time async field validation
- 🔐 Password strength meter with visual feedback
- ✨ Glassmorphism forms with gold accents
- 🔄 No page reload error handling
- 🧾 Session-based authentication
- 🧩 Pure Go SQLite (no CGO required)

## 🛠️ Tech Stack

| Layer | Technology |
|-------|------------|
| Backend | Go 1.21+, Fiber v2 |
| Database | GORM + Pure Go SQLite |
| Frontend | Alpine.js 3.x |
| Styling | Tailwind CSS 3.x |
| Auth | bcrypt, Sessions |

## 🚀 Quick Start

Clone the repository:

```bash
git clone https://github.com/smart-developer1791/go-fiber-auth-dragon
cd go-fiber-auth-dragon
```

Initialize and run:

```bash
go mod tidy
go run .
```
Open [http://localhost:3000](http://localhost:3000)

## 🔑 Demo Credentials

| Email | Password |
|-------|----------|
| dragon@temple.cn | dragon888 |

## 🗂️ Project Structure

```text
go-fiber-auth-dragon/
|-- main.go           # Server, routes, handlers, templates
|-- go.mod            # Go modules
|-- render.yaml       # Render deployment config
|-- .gitignore        # Git ignore rules
`-- README.md         # Documentation
```

## 🔌 API Endpoints

| Method | Path | Description |
|--------|------|-------------|
| GET | /login | Login page |
| GET | /register | Register page |
| GET | /dashboard | Protected dashboard |
| POST | /api/login | Login handler |
| POST | /api/register | Register handler |
| POST | /api/logout | Logout handler |
| POST | /api/validate/email | Async email validation |
| POST | /api/validate/password | Password strength check |

## 🎨 Visual Effects

- **Dragon**: CSS keyframe animation flying across screen
- **Lanterns**: Floating with gentle rotation
- **Stars**: Twinkling sparkle effect
- **Clouds**: Drifting traditional Chinese clouds
- **Smoke**: Rising incense particles
- **Temple**: Silhouette with pagoda architecture
- **Emblem**: Yin-Yang inspired dragon seal

## ✅ Validation Features

- Real-time email format checking
- Email availability verification
- Password strength calculation
- Visual strength meter (5 segments)
- Confirm password matching
- Async validation without page reload

## ⚙️ Environment

No environment variables required. SQLite database auto-creates on first run.

---

## 🚢 Deploy in 10 seconds

[![Deploy to Render](https://render.com/images/deploy-to-render-button.svg)](https://render.com/deploy)
