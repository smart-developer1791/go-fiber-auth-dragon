package main

import (
	"log"
	"regexp"
	"strings"
	"time"
	"unicode"

	"github.com/glebarez/sqlite"
	"github.com/gofiber/fiber/v2"
	"github.com/gofiber/fiber/v2/middleware/logger"
	"github.com/gofiber/fiber/v2/middleware/session"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
)

type User struct {
	ID        uint      `gorm:"primarykey"`
	Email     string    `gorm:"uniqueIndex;size:255"`
	Phone     string    `gorm:"size:20"`
	Password  string    `gorm:"size:255"`
	CreatedAt time.Time
}

type ValidationResponse struct {
	Valid   bool   `json:"valid"`
	Message string `json:"message"`
	Strength int   `json:"strength,omitempty"`
}

type AuthResponse struct {
	Success bool   `json:"success"`
	Message string `json:"message"`
	Redirect string `json:"redirect,omitempty"`
}

var (
	db    *gorm.DB
	store *session.Store
)

func main() {
	var err error
	db, err = gorm.Open(sqlite.Open("dragon_temple.db"), &gorm.Config{})
	if err != nil {
		log.Fatal("Failed to connect database:", err)
	}

	db.AutoMigrate(&User{})

	seedDefaultUser()

	store = session.New(session.Config{
		Expiration:     24 * time.Hour,
		CookieSecure:   false,
		CookieHTTPOnly: true,
	})

	app := fiber.New(fiber.Config{
		Views: nil,
	})

	app.Use(logger.New())

	app.Get("/", func(c *fiber.Ctx) error {
		return c.Redirect("/login")
	})

	app.Get("/login", serveLogin)
	app.Get("/register", serveRegister)
	app.Get("/dashboard", authRequired, serveDashboard)

	app.Post("/api/login", handleLogin)
	app.Post("/api/register", handleRegister)
	app.Post("/api/logout", handleLogout)

	app.Post("/api/validate/email", validateEmail)
	app.Post("/api/validate/password", validatePassword)

	port := ":3000"
	log.Printf("Dragon Temple awakens on http://localhost%s", port)
	log.Fatal(app.Listen(port))
}

func seedDefaultUser() {
	var count int64
	db.Model(&User{}).Count(&count)
	if count == 0 {
		hashedPassword, _ := bcrypt.GenerateFromPassword([]byte("dragon888"), bcrypt.DefaultCost)
		defaultUser := User{
			Email:    "dragon@temple.cn",
			Phone:    "+1 (888) 168-8888",
			Password: string(hashedPassword),
		}
		db.Create(&defaultUser)
		log.Println("Default guardian created: dragon@temple.cn / dragon888")
	}
}

func authRequired(c *fiber.Ctx) error {
	sess, err := store.Get(c)
	if err != nil {
		return c.Redirect("/login")
	}
	userID := sess.Get("user_id")
	if userID == nil {
		return c.Redirect("/login")
	}
	return c.Next()
}

func validateEmail(c *fiber.Ctx) error {
	type Request struct {
		Email string `json:"email"`
		Mode  string `json:"mode"`
	}
	var req Request
	if err := c.BodyParser(&req); err != nil {
		return c.JSON(ValidationResponse{Valid: false, Message: "Invalid request"})
	}

	email := strings.TrimSpace(strings.ToLower(req.Email))

	if email == "" {
		return c.JSON(ValidationResponse{Valid: false, Message: "Email is required"})
	}

	emailRegex := regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
	if !emailRegex.MatchString(email) {
		return c.JSON(ValidationResponse{Valid: false, Message: "Invalid email format"})
	}

	var existingUser User
	result := db.Where("email = ?", email).First(&existingUser)

	if req.Mode == "register" {
		if result.Error == nil {
			return c.JSON(ValidationResponse{Valid: false, Message: "This email is already registered"})
		}
		return c.JSON(ValidationResponse{Valid: true, Message: "Email is available"})
	}

	if result.Error != nil {
		return c.JSON(ValidationResponse{Valid: false, Message: "Email not found"})
	}
	return c.JSON(ValidationResponse{Valid: true, Message: "Email recognized"})
}

func validatePassword(c *fiber.Ctx) error {
	type Request struct {
		Password string `json:"password"`
	}
	var req Request
	if err := c.BodyParser(&req); err != nil {
		return c.JSON(ValidationResponse{Valid: false, Message: "Invalid request"})
	}

	password := req.Password
	strength := 0
	var messages []string

	if len(password) >= 8 {
		strength += 25
	} else {
		messages = append(messages, "At least 8 characters")
	}

	hasUpper := false
	hasLower := false
	hasDigit := false
	hasSpecial := false

	for _, char := range password {
		switch {
		case unicode.IsUpper(char):
			hasUpper = true
		case unicode.IsLower(char):
			hasLower = true
		case unicode.IsDigit(char):
			hasDigit = true
		case unicode.IsPunct(char) || unicode.IsSymbol(char):
			hasSpecial = true
		}
	}

	if hasUpper {
		strength += 20
	} else {
		messages = append(messages, "Add uppercase letter")
	}

	if hasLower {
		strength += 20
	} else {
		messages = append(messages, "Add lowercase letter")
	}

	if hasDigit {
		strength += 20
	} else {
		messages = append(messages, "Add number")
	}

	if hasSpecial {
		strength += 15
	} else {
		messages = append(messages, "Add special character")
	}

	message := "Strong password"
	if len(messages) > 0 {
		message = messages[0]
	}

	return c.JSON(ValidationResponse{
		Valid:    strength >= 65,
		Message:  message,
		Strength: strength,
	})
}

func handleLogin(c *fiber.Ctx) error {
	type LoginRequest struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	var req LoginRequest
	if err := c.BodyParser(&req); err != nil {
		return c.JSON(AuthResponse{Success: false, Message: "Invalid request format"})
	}

	email := strings.TrimSpace(strings.ToLower(req.Email))

	var user User
	if err := db.Where("email = ?", email).First(&user).Error; err != nil {
		return c.JSON(AuthResponse{Success: false, Message: "Invalid credentials"})
	}

	if err := bcrypt.CompareHashAndPassword([]byte(user.Password), []byte(req.Password)); err != nil {
		return c.JSON(AuthResponse{Success: false, Message: "Invalid credentials"})
	}

	sess, err := store.Get(c)
	if err != nil {
		return c.JSON(AuthResponse{Success: false, Message: "Session error"})
	}

	sess.Set("user_id", user.ID)
	sess.Set("user_email", user.Email)
	if err := sess.Save(); err != nil {
		return c.JSON(AuthResponse{Success: false, Message: "Session save error"})
	}

	return c.JSON(AuthResponse{Success: true, Message: "Welcome to the temple", Redirect: "/dashboard"})
}

func handleRegister(c *fiber.Ctx) error {
	type RegisterRequest struct {
		Email    string `json:"email"`
		Password string `json:"password"`
	}
	var req RegisterRequest
	if err := c.BodyParser(&req); err != nil {
		return c.JSON(AuthResponse{Success: false, Message: "Invalid request format"})
	}

	email := strings.TrimSpace(strings.ToLower(req.Email))

	emailRegex := regexp.MustCompile(`^[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}$`)
	if !emailRegex.MatchString(email) {
		return c.JSON(AuthResponse{Success: false, Message: "Invalid email format"})
	}

	if len(req.Password) < 8 {
		return c.JSON(AuthResponse{Success: false, Message: "Password too short"})
	}

	var existingUser User
	if db.Where("email = ?", email).First(&existingUser).Error == nil {
		return c.JSON(AuthResponse{Success: false, Message: "Email already registered"})
	}

	hashedPassword, err := bcrypt.GenerateFromPassword([]byte(req.Password), bcrypt.DefaultCost)
	if err != nil {
		return c.JSON(AuthResponse{Success: false, Message: "Password processing error"})
	}

	user := User{
		Email:    email,
		Password: string(hashedPassword),
	}

	if err := db.Create(&user).Error; err != nil {
		return c.JSON(AuthResponse{Success: false, Message: "Registration failed"})
	}

	sess, err := store.Get(c)
	if err != nil {
		return c.JSON(AuthResponse{Success: false, Message: "Session error"})
	}

	sess.Set("user_id", user.ID)
	sess.Set("user_email", user.Email)
	if err := sess.Save(); err != nil {
		return c.JSON(AuthResponse{Success: false, Message: "Session save error"})
	}

	return c.JSON(AuthResponse{Success: true, Message: "Welcome, guardian", Redirect: "/dashboard"})
}

func handleLogout(c *fiber.Ctx) error {
	sess, err := store.Get(c)
	if err != nil {
		return c.Redirect("/login")
	}
	sess.Destroy()
	return c.JSON(AuthResponse{Success: true, Redirect: "/login"})
}

func serveLogin(c *fiber.Ctx) error {
	c.Type("html")
	return c.SendString(loginHTML)
}

func serveRegister(c *fiber.Ctx) error {
	c.Type("html")
	return c.SendString(registerHTML)
}

func serveDashboard(c *fiber.Ctx) error {
	sess, _ := store.Get(c)
	email := sess.Get("user_email").(string)
	
	html := strings.Replace(dashboardHTML, "{{.Email}}", email, -1)
	c.Type("html")
	return c.SendString(html)
}

var loginHTML = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dragon Temple - Enter</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script defer src="https://unpkg.com/alpinejs@3.x.x/dist/cdn.min.js"></script>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Ma+Shan+Zheng&family=Cinzel:wght@400;700&display=swap');
        
        [x-cloak] { display: none !important; }
        
        .font-chinese { font-family: 'Ma Shan Zheng', cursive; }
        .font-temple { font-family: 'Cinzel', serif; }
        
        @keyframes dragon-fly {
            0%, 100% { transform: translateX(-100%) translateY(0) scaleX(1); }
            45% { transform: translateX(100vw) translateY(-30px) scaleX(1); }
            50% { transform: translateX(100vw) translateY(-30px) scaleX(-1); }
            95% { transform: translateX(-100%) translateY(0) scaleX(-1); }
        }
        
        @keyframes float-lantern {
            0%, 100% { transform: translateY(0) rotate(-2deg); }
            50% { transform: translateY(-20px) rotate(2deg); }
        }
        
        @keyframes cloud-drift {
            0% { transform: translateX(-100%); }
            100% { transform: translateX(100vw); }
        }
        
        @keyframes glow-pulse {
            0%, 100% { filter: drop-shadow(0 0 10px #fbbf24) drop-shadow(0 0 20px #dc2626); }
            50% { filter: drop-shadow(0 0 20px #fbbf24) drop-shadow(0 0 40px #dc2626); }
        }
        
        @keyframes smoke-rise {
            0% { transform: translateY(0) scale(1); opacity: 0.8; }
            100% { transform: translateY(-100px) scale(2); opacity: 0; }
        }
        
        @keyframes sparkle {
            0%, 100% { opacity: 0; transform: scale(0); }
            50% { opacity: 1; transform: scale(1); }
        }
        
        .dragon { animation: dragon-fly 20s ease-in-out infinite; }
        .lantern { animation: float-lantern 4s ease-in-out infinite; }
        .cloud { animation: cloud-drift 30s linear infinite; }
        .glow-gold { animation: glow-pulse 3s ease-in-out infinite; }
        .smoke { animation: smoke-rise 4s ease-out infinite; }
        .sparkle { animation: sparkle 2s ease-in-out infinite; }
        
        .temple-gate {
            clip-path: polygon(0% 100%, 5% 20%, 15% 10%, 25% 0%, 75% 0%, 85% 10%, 95% 20%, 100% 100%);
        }
        
        .roof-curve {
            border-radius: 0 0 50% 50% / 0 0 100% 100%;
        }
    </style>
</head>
<body class="min-h-screen overflow-x-hidden bg-gradient-to-b from-slate-900 via-red-950 to-slate-900">
    
    <div class="fixed inset-0 pointer-events-none overflow-hidden">
        <!-- Stars -->
        <div class="absolute inset-0">
            <svg class="w-full h-full">
                <defs>
                    <radialGradient id="starGlow">
                        <stop offset="0%" stop-color="#fef3c7"/>
                        <stop offset="100%" stop-color="transparent"/>
                    </radialGradient>
                </defs>
                <g class="sparkle" style="animation-delay: 0s">
                    <circle cx="10%" cy="15%" r="2" fill="url(#starGlow)"/>
                </g>
                <g class="sparkle" style="animation-delay: 0.5s">
                    <circle cx="25%" cy="8%" r="1.5" fill="url(#starGlow)"/>
                </g>
                <g class="sparkle" style="animation-delay: 1s">
                    <circle cx="40%" cy="20%" r="2" fill="url(#starGlow)"/>
                </g>
                <g class="sparkle" style="animation-delay: 1.5s">
                    <circle cx="60%" cy="12%" r="1.5" fill="url(#starGlow)"/>
                </g>
                <g class="sparkle" style="animation-delay: 2s">
                    <circle cx="80%" cy="18%" r="2" fill="url(#starGlow)"/>
                </g>
                <g class="sparkle" style="animation-delay: 0.3s">
                    <circle cx="90%" cy="25%" r="1.5" fill="url(#starGlow)"/>
                </g>
            </svg>
        </div>
        
        <!-- Clouds -->
        <svg class="cloud absolute top-10 h-24 w-48 text-red-900/30" style="animation-delay: 0s" viewBox="0 0 200 100">
            <ellipse cx="60" cy="60" rx="50" ry="30" fill="currentColor"/>
            <ellipse cx="100" cy="50" rx="60" ry="35" fill="currentColor"/>
            <ellipse cx="150" cy="60" rx="45" ry="28" fill="currentColor"/>
        </svg>
        <svg class="cloud absolute top-32 h-20 w-40 text-amber-900/20" style="animation-delay: -10s" viewBox="0 0 200 100">
            <ellipse cx="60" cy="60" rx="50" ry="30" fill="currentColor"/>
            <ellipse cx="100" cy="50" rx="60" ry="35" fill="currentColor"/>
            <ellipse cx="150" cy="60" rx="45" ry="28" fill="currentColor"/>
        </svg>
        
        <!-- Dragon -->
        <svg class="dragon absolute top-20 h-32 w-64 glow-gold" viewBox="0 0 300 100">
            <defs>
                <linearGradient id="dragonBody" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stop-color="#dc2626"/>
                    <stop offset="50%" stop-color="#f59e0b"/>
                    <stop offset="100%" stop-color="#dc2626"/>
                </linearGradient>
                <linearGradient id="dragonScale" x1="0%" y1="0%" x2="0%" y2="100%">
                    <stop offset="0%" stop-color="#fbbf24"/>
                    <stop offset="100%" stop-color="#b45309"/>
                </linearGradient>
            </defs>
            <!-- Body -->
            <path d="M20,50 Q40,30 80,40 T140,35 T200,45 T260,40 Q280,38 290,50" 
                  stroke="url(#dragonBody)" stroke-width="12" fill="none" stroke-linecap="round"/>
            <!-- Scales -->
            <g fill="url(#dragonScale)">
                <circle cx="60" cy="38" r="4"/>
                <circle cx="100" cy="35" r="4"/>
                <circle cx="140" cy="38" r="4"/>
                <circle cx="180" cy="42" r="4"/>
                <circle cx="220" cy="40" r="4"/>
            </g>
            <!-- Head -->
            <ellipse cx="30" cy="48" rx="18" ry="12" fill="#dc2626"/>
            <circle cx="22" cy="44" r="4" fill="#fef3c7"/>
            <circle cx="22" cy="44" r="2" fill="#1e1e1e"/>
            <!-- Horns -->
            <path d="M35,38 Q45,25 40,20" stroke="#b45309" stroke-width="3" fill="none"/>
            <path d="M40,36 Q52,28 48,22" stroke="#b45309" stroke-width="3" fill="none"/>
            <!-- Whiskers -->
            <path d="M15,50 Q5,45 0,40" stroke="#fbbf24" stroke-width="2" fill="none"/>
            <path d="M15,52 Q5,55 0,60" stroke="#fbbf24" stroke-width="2" fill="none"/>
            <!-- Tail -->
            <path d="M280,42 Q295,35 298,50 Q295,65 280,58" fill="#dc2626"/>
            <!-- Legs/Claws -->
            <g stroke="#b45309" stroke-width="2" fill="none">
                <path d="M70,48 Q65,60 60,65"/>
                <path d="M130,45 Q125,58 120,62"/>
                <path d="M200,50 Q195,62 190,66"/>
            </g>
            <!-- Fire breath -->
            <g class="glow-gold">
                <ellipse cx="5" cy="48" rx="8" ry="4" fill="#f97316" opacity="0.8"/>
                <ellipse cx="-5" cy="48" rx="6" ry="3" fill="#fbbf24" opacity="0.6"/>
            </g>
        </svg>
        
        <!-- Floating Lanterns -->
        <div class="lantern absolute top-40 left-[10%]" style="animation-delay: 0s">
            <svg class="h-20 w-12" viewBox="0 0 50 80">
                <defs>
                    <radialGradient id="lanternGlow1" cx="50%" cy="50%" r="50%">
                        <stop offset="0%" stop-color="#fef3c7"/>
                        <stop offset="100%" stop-color="#dc2626"/>
                    </radialGradient>
                </defs>
                <rect x="18" y="0" width="14" height="8" fill="#b45309"/>
                <line x1="25" y1="8" x2="25" y2="15" stroke="#fbbf24" stroke-width="2"/>
                <ellipse cx="25" cy="45" rx="20" ry="28" fill="url(#lanternGlow1)"/>
                <line x1="25" y1="73" x2="25" y2="80" stroke="#fbbf24" stroke-width="1"/>
                <circle cx="25" cy="80" r="2" fill="#dc2626"/>
            </svg>
        </div>
        
        <div class="lantern absolute top-60 right-[15%]" style="animation-delay: -1s">
            <svg class="h-16 w-10" viewBox="0 0 50 80">
                <defs>
                    <radialGradient id="lanternGlow2" cx="50%" cy="50%" r="50%">
                        <stop offset="0%" stop-color="#fef3c7"/>
                        <stop offset="100%" stop-color="#dc2626"/>
                    </radialGradient>
                </defs>
                <rect x="18" y="0" width="14" height="8" fill="#b45309"/>
                <line x1="25" y1="8" x2="25" y2="15" stroke="#fbbf24" stroke-width="2"/>
                <ellipse cx="25" cy="45" rx="20" ry="28" fill="url(#lanternGlow2)"/>
                <line x1="25" y1="73" x2="25" y2="80" stroke="#fbbf24" stroke-width="1"/>
                <circle cx="25" cy="80" r="2" fill="#dc2626"/>
            </svg>
        </div>
        
        <div class="lantern absolute top-32 left-[75%]" style="animation-delay: -2s">
            <svg class="h-14 w-8" viewBox="0 0 50 80">
                <ellipse cx="25" cy="45" rx="20" ry="28" fill="#dc2626" opacity="0.9"/>
                <ellipse cx="25" cy="45" rx="12" ry="18" fill="#fef3c7" opacity="0.3"/>
            </svg>
        </div>
        
        <!-- Incense Smoke -->
        <div class="absolute bottom-20 left-1/2 transform -translate-x-1/2">
            <div class="smoke" style="animation-delay: 0s">
                <svg class="h-8 w-8 text-gray-400/40" viewBox="0 0 40 40">
                    <ellipse cx="20" cy="20" rx="15" ry="10" fill="currentColor"/>
                </svg>
            </div>
            <div class="smoke absolute top-0" style="animation-delay: 1s">
                <svg class="h-6 w-6 text-gray-300/30" viewBox="0 0 40 40">
                    <ellipse cx="20" cy="20" rx="12" ry="8" fill="currentColor"/>
                </svg>
            </div>
            <div class="smoke absolute top-0 left-2" style="animation-delay: 2s">
                <svg class="h-7 w-7 text-gray-400/35" viewBox="0 0 40 40">
                    <ellipse cx="20" cy="20" rx="13" ry="9" fill="currentColor"/>
                </svg>
            </div>
        </div>
        
        <!-- Temple Silhouette -->
        <div class="absolute bottom-0 left-0 right-0">
            <svg class="w-full h-40 text-slate-950" viewBox="0 0 1200 150" preserveAspectRatio="none">
                <!-- Main Temple -->
                <path d="M400,150 L400,80 L420,60 L450,40 L500,20 L550,10 L600,5 L650,10 L700,20 L750,40 L780,60 L800,80 L800,150 Z" fill="currentColor"/>
                <!-- Roof layers -->
                <path d="M380,85 Q500,50 600,45 Q700,50 820,85" stroke="#1e1e1e" stroke-width="3" fill="none"/>
                <path d="M420,65 Q500,40 600,35 Q700,40 780,65" stroke="#1e1e1e" stroke-width="2" fill="none"/>
                <!-- Side pagodas -->
                <path d="M150,150 L150,100 L170,80 L200,70 L230,80 L250,100 L250,150 Z" fill="currentColor"/>
                <path d="M950,150 L950,100 L970,80 L1000,70 L1030,80 L1050,100 L1050,150 Z" fill="currentColor"/>
                <!-- Ground -->
                <rect x="0" y="140" width="1200" height="20" fill="currentColor"/>
            </svg>
        </div>
    </div>
    
    <!-- Main Content -->
    <div class="relative z-10 min-h-screen flex items-center justify-center p-4"
         x-data="loginForm()">
        
        <div class="w-full max-w-md">
            <!-- Temple Gate Frame -->
            <div class="relative">
                <!-- Decorative roof -->
                <div class="absolute -top-8 left-1/2 transform -translate-x-1/2 w-full sm:w-[120%]">
                    <svg class="w-full h-12" viewBox="0 0 400 50">
                        <defs>
                            <linearGradient id="roofGold" x1="0%" y1="0%" x2="0%" y2="100%">
                                <stop offset="0%" stop-color="#fbbf24"/>
                                <stop offset="100%" stop-color="#b45309"/>
                            </linearGradient>
                        </defs>
                        <path d="M0,50 Q50,45 100,35 Q150,20 200,15 Q250,20 300,35 Q350,45 400,50" 
                              fill="none" stroke="url(#roofGold)" stroke-width="4"/>
                        <path d="M50,45 Q100,35 150,28 Q200,22 250,28 Q300,35 350,45" 
                              fill="none" stroke="url(#roofGold)" stroke-width="2"/>
                    </svg>
                </div>
                
                <!-- Main card -->
                <div class="backdrop-blur-xl bg-gradient-to-b from-red-950/80 to-slate-900/90 rounded-lg border-2 border-amber-600/50 shadow-2xl shadow-red-900/50 p-8 pt-12">
                    
                    <!-- Dragon emblem -->
                    <div class="flex justify-center mb-6">
                        <div class="relative">
                            <svg class="w-20 h-20 glow-gold" viewBox="0 0 100 100">
                                <defs>
                                    <linearGradient id="emblemGold" x1="0%" y1="0%" x2="100%" y2="100%">
                                        <stop offset="0%" stop-color="#fbbf24"/>
                                        <stop offset="50%" stop-color="#f59e0b"/>
                                        <stop offset="100%" stop-color="#b45309"/>
                                    </linearGradient>
                                </defs>
                                <circle cx="50" cy="50" r="45" fill="none" stroke="url(#emblemGold)" stroke-width="3"/>
                                <circle cx="50" cy="50" r="38" fill="none" stroke="url(#emblemGold)" stroke-width="1"/>
                                <!-- Yin Yang inspired dragon -->
                                <path d="M50,15 Q75,25 75,50 Q75,75 50,85 Q25,75 25,50 Q25,25 50,15" 
                                      fill="none" stroke="url(#emblemGold)" stroke-width="2"/>
                                <circle cx="40" cy="40" r="6" fill="#dc2626"/>
                                <circle cx="60" cy="60" r="6" fill="#fbbf24"/>
                                <path d="M35,50 Q50,35 65,50 Q50,65 35,50" fill="none" stroke="url(#emblemGold)" stroke-width="1.5"/>
                            </svg>
                        </div>
                    </div>
                    
                    <h1 class="font-temple text-3xl text-center text-amber-400 mb-2 tracking-wider">
                        DRAGON TEMPLE
                    </h1>
                    <p class="font-chinese text-xl text-center text-red-400 mb-8">
                        Enter the Sacred Gate
                    </p>
                    
                    <!-- Error message -->
                    <div x-show="error" x-cloak
                         x-transition:enter="transition ease-out duration-300"
                         x-transition:enter-start="opacity-0 transform -translate-y-2"
                         x-transition:enter-end="opacity-100 transform translate-y-0"
                         class="mb-6 p-4 bg-red-900/50 border border-red-500/50 rounded-lg">
                        <div class="flex items-center gap-3">
                            <svg class="w-5 h-5 text-red-400 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                <circle cx="12" cy="12" r="10"/>
                                <line x1="12" y1="8" x2="12" y2="12"/>
                                <circle cx="12" cy="16" r="1" fill="currentColor"/>
                            </svg>
                            <span class="text-red-300 text-sm" x-text="error"></span>
                        </div>
                    </div>
                    
                    <form @submit.prevent="submit" class="space-y-6">
                        <!-- Email -->
                        <div class="space-y-2">
                            <label class="block text-amber-300/80 text-sm font-medium">
                                Sacred Scroll (Email)
                            </label>
                            <div class="relative">
                                <input type="email"
                                       x-model="email"
                                       @blur="validateEmail"
                                       @input="emailStatus = null"
                                       :class="emailStatus === false ? 'border-red-500 ring-red-500/30' : emailStatus === true ? 'border-emerald-500 ring-emerald-500/30' : 'border-amber-600/30'"
                                       class="w-full bg-slate-900/60 text-amber-100 placeholder-amber-900/50 rounded-lg px-4 py-3 pl-12 border-2 focus:outline-none focus:ring-2 focus:ring-amber-500/30 focus:border-amber-500 transition-all duration-300"
                                       placeholder="guardian@temple.cn">
                                <div class="absolute left-4 top-1/2 transform -translate-y-1/2">
                                    <svg class="w-5 h-5 text-amber-600" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <rect x="2" y="4" width="20" height="16" rx="2"/>
                                        <path d="M22,6 L12,13 L2,6"/>
                                    </svg>
                                </div>
                                <div class="absolute right-4 top-1/2 transform -translate-y-1/2">
                                    <svg x-show="emailStatus === true" class="w-5 h-5 text-emerald-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <path d="M20 6L9 17l-5-5"/>
                                    </svg>
                                    <svg x-show="emailStatus === false" class="w-5 h-5 text-red-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <circle cx="12" cy="12" r="10"/>
                                        <line x1="15" y1="9" x2="9" y2="15"/>
                                        <line x1="9" y1="9" x2="15" y2="15"/>
                                    </svg>
                                </div>
                            </div>
                            <p x-show="emailMessage" x-text="emailMessage" 
                               :class="emailStatus ? 'text-emerald-400' : 'text-red-400'"
                               class="text-xs mt-1"></p>
                        </div>
                        
                        <!-- Password -->
                        <div class="space-y-2">
                            <label class="block text-amber-300/80 text-sm font-medium">
                                Secret Mantra (Password)
                            </label>
                            <div class="relative">
                                <input :type="showPassword ? 'text' : 'password'"
                                       x-model="password"
                                       class="w-full bg-slate-900/60 text-amber-100 placeholder-amber-900/50 rounded-lg px-4 py-3 pl-12 pr-12 border-2 border-amber-600/30 focus:outline-none focus:ring-2 focus:ring-amber-500/30 focus:border-amber-500 transition-all duration-300"
                                       placeholder="Enter your mantra">
                                <div class="absolute left-4 top-1/2 transform -translate-y-1/2">
                                    <svg class="w-5 h-5 text-amber-600" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <rect x="3" y="11" width="18" height="11" rx="2"/>
                                        <circle cx="12" cy="16" r="1"/>
                                        <path d="M7,11 V7 A5,5 0 0 1 17,7 V11"/>
                                    </svg>
                                </div>
                                <button type="button" @click="showPassword = !showPassword"
                                        class="absolute right-4 top-1/2 transform -translate-y-1/2 text-amber-600 hover:text-amber-400 transition-colors">
                                    <svg x-show="!showPassword" class="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
                                        <circle cx="12" cy="12" r="3"/>
                                    </svg>
                                    <svg x-show="showPassword" class="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94M9.9 4.24A9.12 9.12 0 0112 4c7 0 11 8 11 8a18.5 18.5 0 01-2.16 3.19m-6.72-1.07a3 3 0 11-4.24-4.24"/>
                                        <line x1="1" y1="1" x2="23" y2="23"/>
                                    </svg>
                                </button>
                            </div>
                        </div>
                        
                        <!-- Submit -->
                        <button type="submit"
                                :disabled="loading"
                                class="group relative w-full py-4 bg-gradient-to-r from-red-700 via-red-600 to-red-700 hover:from-red-600 hover:via-red-500 hover:to-red-600 text-amber-100 font-temple text-lg tracking-wider rounded-lg transition-all duration-300 transform hover:scale-[1.02] hover:shadow-xl hover:shadow-red-900/50 disabled:opacity-50 disabled:cursor-not-allowed overflow-hidden">
                            <span x-show="!loading" class="relative z-10 flex items-center justify-center gap-2">
                                <svg class="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                    <path d="M15 3h4a2 2 0 012 2v14a2 2 0 01-2 2h-4M10 17l5-5-5-5M15 12H3"/>
                                </svg>
                                ENTER THE TEMPLE
                            </span>
                            <span x-show="loading" class="flex items-center justify-center gap-2">
                                <svg class="w-5 h-5 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                    <circle cx="12" cy="12" r="10" stroke-dasharray="32" stroke-dashoffset="32"/>
                                </svg>
                                Opening gates...
                            </span>
                            <div class="absolute inset-0 bg-gradient-to-r from-amber-500/0 via-amber-500/20 to-amber-500/0 translate-x-[-100%] group-hover:translate-x-[100%] transition-transform duration-700"></div>
                        </button>
                    </form>
                    
                    <!-- Register link -->
                    <div class="mt-8 text-center">
                        <p class="text-amber-300/60 text-sm">
                            Seek enlightenment?
                            <a href="/register" class="text-amber-400 hover:text-amber-300 font-medium transition-colors ml-1">
                                Join the Order
                            </a>
                        </p>
                    </div>
                    
                    <!-- Demo credentials -->
                    <div class="mt-6 p-4 bg-amber-900/20 rounded-lg border border-amber-600/20">
                        <p class="text-amber-400/80 text-xs text-center mb-2">Demo Guardian</p>
                        <div class="flex justify-center gap-4 text-amber-300/60 text-xs font-mono">
                            <span>dragon@temple.cn</span>
                            <span class="text-amber-600">|</span>
                            <span>dragon888</span>
                        </div>
                    </div>
                </div>
                
                <!-- Bottom ornament -->
                <div class="absolute -bottom-4 left-1/2 transform -translate-x-1/2">
                    <svg class="w-32 h-8" viewBox="0 0 120 30">
                        <defs>
                            <linearGradient id="ornamentGold" x1="0%" y1="0%" x2="100%" y2="0%">
                                <stop offset="0%" stop-color="#b45309"/>
                                <stop offset="50%" stop-color="#fbbf24"/>
                                <stop offset="100%" stop-color="#b45309"/>
                            </linearGradient>
                        </defs>
                        <path d="M0,15 Q30,5 60,15 Q90,25 120,15" fill="none" stroke="url(#ornamentGold)" stroke-width="2"/>
                        <circle cx="60" cy="15" r="4" fill="#fbbf24"/>
                    </svg>
                </div>
            </div>
        </div>
    </div>
    
    <script>
        function loginForm() {
            return {
                email: '',
                password: '',
                showPassword: false,
                loading: false,
                error: null,
                emailStatus: null,
                emailMessage: null,
                
                async validateEmail() {
                    if (!this.email) {
                        this.emailStatus = false;
                        this.emailMessage = 'Email is required';
                        return;
                    }
                    
                    try {
                        const res = await fetch('/api/validate/email', {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify({email: this.email, mode: 'login'})
                        });
                        const data = await res.json();
                        this.emailStatus = data.valid;
                        this.emailMessage = data.message;
                    } catch (e) {
                        this.emailStatus = false;
                        this.emailMessage = 'Validation failed';
                    }
                },
                
                async submit() {
                    this.error = null;
                    
                    if (!this.email || !this.password) {
                        this.error = 'Please fill all fields';
                        return;
                    }
                    
                    this.loading = true;
                    
                    try {
                        const res = await fetch('/api/login', {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify({
                                email: this.email,
                                password: this.password
                            })
                        });
                        
                        const data = await res.json();
                        
                        if (data.success) {
                            window.location.href = data.redirect;
                        } else {
                            this.error = data.message;
                        }
                    } catch (e) {
                        this.error = 'Connection failed. The temple is unreachable.';
                    } finally {
                        this.loading = false;
                    }
                }
            }
        }
    </script>
</body>
</html>`

var registerHTML = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dragon Temple - Join</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script defer src="https://unpkg.com/alpinejs@3.x.x/dist/cdn.min.js"></script>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Ma+Shan+Zheng&family=Cinzel:wght@400;700&display=swap');
        
        [x-cloak] { display: none !important; }
        
        .font-chinese { font-family: 'Ma Shan Zheng', cursive; }
        .font-temple { font-family: 'Cinzel', serif; }
        
        @keyframes dragon-fly {
            0%, 100% { transform: translateX(-100%) translateY(0) scaleX(1); }
            45% { transform: translateX(100vw) translateY(-30px) scaleX(1); }
            50% { transform: translateX(100vw) translateY(-30px) scaleX(-1); }
            95% { transform: translateX(-100%) translateY(0) scaleX(-1); }
        }
        
        @keyframes float-lantern {
            0%, 100% { transform: translateY(0) rotate(-2deg); }
            50% { transform: translateY(-20px) rotate(2deg); }
        }
        
        @keyframes cloud-drift {
            0% { transform: translateX(-100%); }
            100% { transform: translateX(100vw); }
        }
        
        @keyframes glow-pulse {
            0%, 100% { filter: drop-shadow(0 0 10px #fbbf24) drop-shadow(0 0 20px #dc2626); }
            50% { filter: drop-shadow(0 0 20px #fbbf24) drop-shadow(0 0 40px #dc2626); }
        }
        
        @keyframes smoke-rise {
            0% { transform: translateY(0) scale(1); opacity: 0.8; }
            100% { transform: translateY(-100px) scale(2); opacity: 0; }
        }
        
        @keyframes sparkle {
            0%, 100% { opacity: 0; transform: scale(0); }
            50% { opacity: 1; transform: scale(1); }
        }
        
        .dragon { animation: dragon-fly 20s ease-in-out infinite; }
        .lantern { animation: float-lantern 4s ease-in-out infinite; }
        .cloud { animation: cloud-drift 30s linear infinite; }
        .glow-gold { animation: glow-pulse 3s ease-in-out infinite; }
        .smoke { animation: smoke-rise 4s ease-out infinite; }
        .sparkle { animation: sparkle 2s ease-in-out infinite; }
    </style>
</head>
<body class="min-h-screen overflow-x-hidden bg-gradient-to-b from-slate-900 via-red-950 to-slate-900">
    
    <!-- Background (same as login) -->
    <div class="fixed inset-0 pointer-events-none overflow-hidden">
        <div class="absolute inset-0">
            <svg class="w-full h-full">
                <defs>
                    <radialGradient id="starGlow">
                        <stop offset="0%" stop-color="#fef3c7"/>
                        <stop offset="100%" stop-color="transparent"/>
                    </radialGradient>
                </defs>
                <g class="sparkle" style="animation-delay: 0s"><circle cx="10%" cy="15%" r="2" fill="url(#starGlow)"/></g>
                <g class="sparkle" style="animation-delay: 0.5s"><circle cx="25%" cy="8%" r="1.5" fill="url(#starGlow)"/></g>
                <g class="sparkle" style="animation-delay: 1s"><circle cx="40%" cy="20%" r="2" fill="url(#starGlow)"/></g>
                <g class="sparkle" style="animation-delay: 1.5s"><circle cx="60%" cy="12%" r="1.5" fill="url(#starGlow)"/></g>
                <g class="sparkle" style="animation-delay: 2s"><circle cx="80%" cy="18%" r="2" fill="url(#starGlow)"/></g>
            </svg>
        </div>
        
        <svg class="cloud absolute top-10 h-24 w-48 text-red-900/30" style="animation-delay: 0s" viewBox="0 0 200 100">
            <ellipse cx="60" cy="60" rx="50" ry="30" fill="currentColor"/>
            <ellipse cx="100" cy="50" rx="60" ry="35" fill="currentColor"/>
            <ellipse cx="150" cy="60" rx="45" ry="28" fill="currentColor"/>
        </svg>
        
        <svg class="dragon absolute top-20 h-32 w-64 glow-gold" viewBox="0 0 300 100">
            <defs>
                <linearGradient id="dragonBody" x1="0%" y1="0%" x2="100%" y2="0%">
                    <stop offset="0%" stop-color="#dc2626"/>
                    <stop offset="50%" stop-color="#f59e0b"/>
                    <stop offset="100%" stop-color="#dc2626"/>
                </linearGradient>
            </defs>
            <path d="M20,50 Q40,30 80,40 T140,35 T200,45 T260,40 Q280,38 290,50" stroke="url(#dragonBody)" stroke-width="12" fill="none" stroke-linecap="round"/>
            <ellipse cx="30" cy="48" rx="18" ry="12" fill="#dc2626"/>
            <circle cx="22" cy="44" r="4" fill="#fef3c7"/>
            <circle cx="22" cy="44" r="2" fill="#1e1e1e"/>
            <path d="M35,38 Q45,25 40,20" stroke="#b45309" stroke-width="3" fill="none"/>
            <path d="M280,42 Q295,35 298,50 Q295,65 280,58" fill="#dc2626"/>
        </svg>
        
        <div class="lantern absolute top-40 left-[10%]" style="animation-delay: 0s">
            <svg class="h-20 w-12" viewBox="0 0 50 80">
                <defs>
                    <radialGradient id="lanternGlow1" cx="50%" cy="50%" r="50%">
                        <stop offset="0%" stop-color="#fef3c7"/>
                        <stop offset="100%" stop-color="#dc2626"/>
                    </radialGradient>
                </defs>
                <rect x="18" y="0" width="14" height="8" fill="#b45309"/>
                <ellipse cx="25" cy="45" rx="20" ry="28" fill="url(#lanternGlow1)"/>
            </svg>
        </div>
        
        <div class="lantern absolute top-60 right-[15%]" style="animation-delay: -1s">
            <svg class="h-16 w-10" viewBox="0 0 50 80">
                <ellipse cx="25" cy="45" rx="20" ry="28" fill="#dc2626" opacity="0.9"/>
            </svg>
        </div>
        
        <div class="absolute bottom-0 left-0 right-0">
            <svg class="w-full h-40 text-slate-950" viewBox="0 0 1200 150" preserveAspectRatio="none">
                <path d="M400,150 L400,80 L420,60 L450,40 L500,20 L550,10 L600,5 L650,10 L700,20 L750,40 L780,60 L800,80 L800,150 Z" fill="currentColor"/>
                <path d="M150,150 L150,100 L170,80 L200,70 L230,80 L250,100 L250,150 Z" fill="currentColor"/>
                <path d="M950,150 L950,100 L970,80 L1000,70 L1030,80 L1050,100 L1050,150 Z" fill="currentColor"/>
                <rect x="0" y="140" width="1200" height="20" fill="currentColor"/>
            </svg>
        </div>
    </div>
    
    <!-- Main Content -->
    <div class="relative z-10 min-h-screen flex items-center justify-center p-4"
         x-data="registerForm()">
        
        <div class="w-full max-w-md">
            <div class="relative">
                <!-- Decorative roof -->
                <div class="absolute -top-8 left-1/2 transform -translate-x-1/2 w-full sm:w-[120%]">
                    <svg class="w-full h-12" viewBox="0 0 400 50">
                        <defs>
                            <linearGradient id="roofGold" x1="0%" y1="0%" x2="0%" y2="100%">
                                <stop offset="0%" stop-color="#fbbf24"/>
                                <stop offset="100%" stop-color="#b45309"/>
                            </linearGradient>
                        </defs>
                        <path d="M0,50 Q50,45 100,35 Q150,20 200,15 Q250,20 300,35 Q350,45 400,50" fill="none" stroke="url(#roofGold)" stroke-width="4"/>
                    </svg>
                </div>
                
                <div class="backdrop-blur-xl bg-gradient-to-b from-red-950/80 to-slate-900/90 rounded-lg border-2 border-amber-600/50 shadow-2xl shadow-red-900/50 p-8 pt-12">
                    
                    <!-- Dragon emblem -->
                    <div class="flex justify-center mb-6">
                        <svg class="w-20 h-20 glow-gold" viewBox="0 0 100 100">
                            <defs>
                                <linearGradient id="emblemGold" x1="0%" y1="0%" x2="100%" y2="100%">
                                    <stop offset="0%" stop-color="#fbbf24"/>
                                    <stop offset="50%" stop-color="#f59e0b"/>
                                    <stop offset="100%" stop-color="#b45309"/>
                                </linearGradient>
                            </defs>
                            <circle cx="50" cy="50" r="45" fill="none" stroke="url(#emblemGold)" stroke-width="3"/>
                            <circle cx="50" cy="50" r="38" fill="none" stroke="url(#emblemGold)" stroke-width="1"/>
                            <path d="M50,15 Q75,25 75,50 Q75,75 50,85 Q25,75 25,50 Q25,25 50,15" fill="none" stroke="url(#emblemGold)" stroke-width="2"/>
                            <circle cx="40" cy="40" r="6" fill="#dc2626"/>
                            <circle cx="60" cy="60" r="6" fill="#fbbf24"/>
                        </svg>
                    </div>
                    
                    <h1 class="font-temple text-3xl text-center text-amber-400 mb-2 tracking-wider">
                        JOIN THE ORDER
                    </h1>
                    <p class="font-chinese text-xl text-center text-red-400 mb-8">
                        Begin Your Journey
                    </p>
                    
                    <!-- Error message -->
                    <div x-show="error" x-cloak
                         x-transition:enter="transition ease-out duration-300"
                         x-transition:enter-start="opacity-0 transform -translate-y-2"
                         x-transition:enter-end="opacity-100 transform translate-y-0"
                         class="mb-6 p-4 bg-red-900/50 border border-red-500/50 rounded-lg">
                        <div class="flex items-center gap-3">
                            <svg class="w-5 h-5 text-red-400 flex-shrink-0" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                <circle cx="12" cy="12" r="10"/>
                                <line x1="12" y1="8" x2="12" y2="12"/>
                                <circle cx="12" cy="16" r="1" fill="currentColor"/>
                            </svg>
                            <span class="text-red-300 text-sm" x-text="error"></span>
                        </div>
                    </div>
                    
                    <form @submit.prevent="submit" class="space-y-6">
                        <!-- Email -->
                        <div class="space-y-2">
                            <label class="block text-amber-300/80 text-sm font-medium">
                                Sacred Scroll (Email)
                            </label>
                            <div class="relative">
                                <input type="email"
                                       x-model="email"
                                       @blur="validateEmail"
                                       @input="emailStatus = null"
                                       :class="emailStatus === false ? 'border-red-500 ring-red-500/30' : emailStatus === true ? 'border-emerald-500 ring-emerald-500/30' : 'border-amber-600/30'"
                                       class="w-full bg-slate-900/60 text-amber-100 placeholder-amber-900/50 rounded-lg px-4 py-3 pl-12 border-2 focus:outline-none focus:ring-2 focus:ring-amber-500/30 focus:border-amber-500 transition-all duration-300"
                                       placeholder="your@email.com">
                                <div class="absolute left-4 top-1/2 transform -translate-y-1/2">
                                    <svg class="w-5 h-5 text-amber-600" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <rect x="2" y="4" width="20" height="16" rx="2"/>
                                        <path d="M22,6 L12,13 L2,6"/>
                                    </svg>
                                </div>
                                <div class="absolute right-4 top-1/2 transform -translate-y-1/2">
                                    <svg x-show="emailStatus === true" class="w-5 h-5 text-emerald-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <path d="M20 6L9 17l-5-5"/>
                                    </svg>
                                    <svg x-show="emailStatus === false" class="w-5 h-5 text-red-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <circle cx="12" cy="12" r="10"/>
                                        <line x1="15" y1="9" x2="9" y2="15"/>
                                        <line x1="9" y1="9" x2="15" y2="15"/>
                                    </svg>
                                </div>
                            </div>
                            <p x-show="emailMessage" x-text="emailMessage" 
                               :class="emailStatus ? 'text-emerald-400' : 'text-red-400'"
                               class="text-xs mt-1"></p>
                        </div>
                        
                        <!-- Password -->
                        <div class="space-y-2">
                            <label class="block text-amber-300/80 text-sm font-medium">
                                Secret Mantra (Password)
                            </label>
                            <div class="relative">
                                <input :type="showPassword ? 'text' : 'password'"
                                       x-model="password"
                                       @input="validatePassword"
                                       class="w-full bg-slate-900/60 text-amber-100 placeholder-amber-900/50 rounded-lg px-4 py-3 pl-12 pr-12 border-2 border-amber-600/30 focus:outline-none focus:ring-2 focus:ring-amber-500/30 focus:border-amber-500 transition-all duration-300"
                                       placeholder="Create your mantra">
                                <div class="absolute left-4 top-1/2 transform -translate-y-1/2">
                                    <svg class="w-5 h-5 text-amber-600" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <rect x="3" y="11" width="18" height="11" rx="2"/>
                                        <circle cx="12" cy="16" r="1"/>
                                        <path d="M7,11 V7 A5,5 0 0 1 17,7 V11"/>
                                    </svg>
                                </div>
                                <button type="button" @click="showPassword = !showPassword"
                                        class="absolute right-4 top-1/2 transform -translate-y-1/2 text-amber-600 hover:text-amber-400 transition-colors">
                                    <svg x-show="!showPassword" class="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"/>
                                        <circle cx="12" cy="12" r="3"/>
                                    </svg>
                                    <svg x-show="showPassword" class="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <path d="M17.94 17.94A10.07 10.07 0 0112 20c-7 0-11-8-11-8a18.45 18.45 0 015.06-5.94"/>
                                        <line x1="1" y1="1" x2="23" y2="23"/>
                                    </svg>
                                </button>
                            </div>
                            
                            <!-- Strength meter -->
                            <div x-show="password.length > 0" class="space-y-2">
                                <div class="flex gap-1">
                                    <template x-for="i in 5" :key="i">
                                        <div class="h-1.5 flex-1 rounded-full transition-all duration-300"
                                             :class="passwordStrength >= i * 20 ? 
                                                     (passwordStrength >= 80 ? 'bg-emerald-500' : 
                                                      passwordStrength >= 60 ? 'bg-amber-500' : 
                                                      passwordStrength >= 40 ? 'bg-orange-500' : 'bg-red-500') : 
                                                     'bg-slate-700'">
                                        </div>
                                    </template>
                                </div>
                                <p class="text-xs" 
                                   :class="passwordStrength >= 65 ? 'text-emerald-400' : 'text-amber-400'"
                                   x-text="passwordMessage"></p>
                            </div>
                        </div>
                        
                        <!-- Confirm Password -->
                        <div class="space-y-2">
                            <label class="block text-amber-300/80 text-sm font-medium">
                                Confirm Mantra
                            </label>
                            <div class="relative">
                                <input :type="showPassword ? 'text' : 'password'"
                                       x-model="confirmPassword"
                                       :class="confirmPassword && confirmPassword !== password ? 'border-red-500' : confirmPassword && confirmPassword === password ? 'border-emerald-500' : 'border-amber-600/30'"
                                       class="w-full bg-slate-900/60 text-amber-100 placeholder-amber-900/50 rounded-lg px-4 py-3 pl-12 border-2 focus:outline-none focus:ring-2 focus:ring-amber-500/30 focus:border-amber-500 transition-all duration-300"
                                       placeholder="Repeat your mantra">
                                <div class="absolute left-4 top-1/2 transform -translate-y-1/2">
                                    <svg class="w-5 h-5 text-amber-600" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <path d="M12 22s8-4 8-10V5l-8-3-8 3v7c0 6 8 10 8 10z"/>
                                    </svg>
                                </div>
                                <div class="absolute right-4 top-1/2 transform -translate-y-1/2">
                                    <svg x-show="confirmPassword && confirmPassword === password" class="w-5 h-5 text-emerald-400" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                        <path d="M20 6L9 17l-5-5"/>
                                    </svg>
                                </div>
                            </div>
                            <p x-show="confirmPassword && confirmPassword !== password" class="text-xs text-red-400">
                                Mantras do not match
                            </p>
                        </div>
                        
                        <!-- Submit -->
                        <button type="submit"
                                :disabled="loading || !canSubmit"
                                class="group relative w-full py-4 bg-gradient-to-r from-red-700 via-red-600 to-red-700 hover:from-red-600 hover:via-red-500 hover:to-red-600 text-amber-100 font-temple text-lg tracking-wider rounded-lg transition-all duration-300 transform hover:scale-[1.02] hover:shadow-xl hover:shadow-red-900/50 disabled:opacity-50 disabled:cursor-not-allowed overflow-hidden">
                            <span x-show="!loading" class="relative z-10 flex items-center justify-center gap-2">
                                <svg class="w-5 h-5" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                    <path d="M16 21v-2a4 4 0 00-4-4H5a4 4 0 00-4 4v2"/>
                                    <circle cx="8.5" cy="7" r="4"/>
                                    <line x1="20" y1="8" x2="20" y2="14"/>
                                    <line x1="23" y1="11" x2="17" y2="11"/>
                                </svg>
                                JOIN THE ORDER
                            </span>
                            <span x-show="loading" class="flex items-center justify-center gap-2">
                                <svg class="w-5 h-5 animate-spin" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                                    <circle cx="12" cy="12" r="10" stroke-dasharray="32" stroke-dashoffset="32"/>
                                </svg>
                                Initiating...
                            </span>
                            <div class="absolute inset-0 bg-gradient-to-r from-amber-500/0 via-amber-500/20 to-amber-500/0 translate-x-[-100%] group-hover:translate-x-[100%] transition-transform duration-700"></div>
                        </button>
                    </form>
                    
                    <!-- Login link -->
                    <div class="mt-8 text-center">
                        <p class="text-amber-300/60 text-sm">
                            Already a guardian?
                            <a href="/login" class="text-amber-400 hover:text-amber-300 font-medium transition-colors ml-1">
                                Enter Temple
                            </a>
                        </p>
                    </div>
                </div>
                
                <!-- Bottom ornament -->
                <div class="absolute -bottom-4 left-1/2 transform -translate-x-1/2">
                    <svg class="w-32 h-8" viewBox="0 0 120 30">
                        <defs>
                            <linearGradient id="ornamentGold" x1="0%" y1="0%" x2="100%" y2="0%">
                                <stop offset="0%" stop-color="#b45309"/>
                                <stop offset="50%" stop-color="#fbbf24"/>
                                <stop offset="100%" stop-color="#b45309"/>
                            </linearGradient>
                        </defs>
                        <path d="M0,15 Q30,5 60,15 Q90,25 120,15" fill="none" stroke="url(#ornamentGold)" stroke-width="2"/>
                        <circle cx="60" cy="15" r="4" fill="#fbbf24"/>
                    </svg>
                </div>
            </div>
        </div>
    </div>
    
    <script>
        function registerForm() {
            return {
                email: '',
                password: '',
                confirmPassword: '',
                showPassword: false,
                loading: false,
                error: null,
                emailStatus: null,
                emailMessage: null,
                passwordStrength: 0,
                passwordMessage: '',
                
                get canSubmit() {
                    return this.emailStatus === true && 
                           this.passwordStrength >= 65 && 
                           this.password === this.confirmPassword &&
                           this.password.length >= 8;
                },
                
                async validateEmail() {
                    if (!this.email) {
                        this.emailStatus = false;
                        this.emailMessage = 'Email is required';
                        return;
                    }
                    
                    try {
                        const res = await fetch('/api/validate/email', {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify({email: this.email, mode: 'register'})
                        });
                        const data = await res.json();
                        this.emailStatus = data.valid;
                        this.emailMessage = data.message;
                    } catch (e) {
                        this.emailStatus = false;
                        this.emailMessage = 'Validation failed';
                    }
                },
                
                async validatePassword() {
                    if (!this.password) {
                        this.passwordStrength = 0;
                        this.passwordMessage = '';
                        return;
                    }
                    
                    try {
                        const res = await fetch('/api/validate/password', {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify({password: this.password})
                        });
                        const data = await res.json();
                        this.passwordStrength = data.strength;
                        this.passwordMessage = data.message;
                    } catch (e) {
                        this.passwordStrength = 0;
                        this.passwordMessage = 'Validation failed';
                    }
                },
                
                async submit() {
                    this.error = null;
                    
                    if (!this.canSubmit) {
                        this.error = 'Please complete all fields correctly';
                        return;
                    }
                    
                    this.loading = true;
                    
                    try {
                        const res = await fetch('/api/register', {
                            method: 'POST',
                            headers: {'Content-Type': 'application/json'},
                            body: JSON.stringify({
                                email: this.email,
                                password: this.password
                            })
                        });
                        
                        const data = await res.json();
                        
                        if (data.success) {
                            window.location.href = data.redirect;
                        } else {
                            this.error = data.message;
                        }
                    } catch (e) {
                        this.error = 'Connection failed. The temple is unreachable.';
                    } finally {
                        this.loading = false;
                    }
                }
            }
        }
    </script>
</body>
</html>`

var dashboardHTML = `<!DOCTYPE html>
<html lang="en">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>Dragon Temple - Sanctuary</title>
    <script src="https://cdn.tailwindcss.com"></script>
    <script defer src="https://unpkg.com/alpinejs@3.x.x/dist/cdn.min.js"></script>
    <style>
        @import url('https://fonts.googleapis.com/css2?family=Ma+Shan+Zheng&family=Cinzel:wght@400;700&display=swap');
        
        .font-chinese { font-family: 'Ma Shan Zheng', cursive; }
        .font-temple { font-family: 'Cinzel', serif; }
        
        @keyframes float-lantern {
            0%, 100% { transform: translateY(0) rotate(-2deg); }
            50% { transform: translateY(-15px) rotate(2deg); }
        }
        
        @keyframes glow-pulse {
            0%, 100% { filter: drop-shadow(0 0 10px #fbbf24) drop-shadow(0 0 20px #dc2626); }
            50% { filter: drop-shadow(0 0 20px #fbbf24) drop-shadow(0 0 40px #dc2626); }
        }
        
        @keyframes incense {
            0% { transform: translateY(0) translateX(0) scale(1); opacity: 0.6; }
            50% { transform: translateY(-30px) translateX(10px) scale(1.2); opacity: 0.3; }
            100% { transform: translateY(-60px) translateX(-5px) scale(1.5); opacity: 0; }
        }
        
        .lantern { animation: float-lantern 4s ease-in-out infinite; }
        .glow-gold { animation: glow-pulse 3s ease-in-out infinite; }
        .incense { animation: incense 3s ease-out infinite; }
    </style>
</head>
<body class="min-h-screen bg-gradient-to-b from-slate-900 via-red-950 to-slate-900">
    
    <!-- Background elements -->
    <div class="fixed inset-0 pointer-events-none overflow-hidden">
        <div class="lantern absolute top-20 left-[5%]" style="animation-delay: 0s">
            <svg class="h-16 w-10" viewBox="0 0 50 80">
                <defs>
                    <radialGradient id="lg1" cx="50%" cy="50%" r="50%">
                        <stop offset="0%" stop-color="#fef3c7"/>
                        <stop offset="100%" stop-color="#dc2626"/>
                    </radialGradient>
                </defs>
                <ellipse cx="25" cy="45" rx="20" ry="28" fill="url(#lg1)"/>
            </svg>
        </div>
        <div class="lantern absolute top-32 right-[8%]" style="animation-delay: -2s">
            <svg class="h-14 w-8" viewBox="0 0 50 80">
                <ellipse cx="25" cy="45" rx="20" ry="28" fill="#dc2626" opacity="0.8"/>
            </svg>
        </div>
    </div>
    
    <!-- Header -->
    <header class="relative z-10 border-b border-amber-600/30 bg-slate-900/80 backdrop-blur-sm">
        <div class="max-w-4xl mx-auto px-6 py-4 flex items-center justify-between">
            <div class="flex items-center gap-4">
                <svg class="w-10 h-10 glow-gold" viewBox="0 0 100 100">
                    <defs>
                        <linearGradient id="hg" x1="0%" y1="0%" x2="100%" y2="100%">
                            <stop offset="0%" stop-color="#fbbf24"/>
                            <stop offset="100%" stop-color="#b45309"/>
                        </linearGradient>
                    </defs>
                    <circle cx="50" cy="50" r="45" fill="none" stroke="url(#hg)" stroke-width="3"/>
                    <path d="M50,15 Q75,25 75,50 Q75,75 50,85 Q25,75 25,50 Q25,25 50,15" fill="none" stroke="url(#hg)" stroke-width="2"/>
                </svg>
                <h1 class="font-temple text-xl text-amber-400 tracking-wider">DRAGON TEMPLE</h1>
            </div>
            
            <div class="flex items-center gap-6" x-data="{loading: false}">
                <span class="text-amber-300/80 text-sm hidden sm:block">{{.Email}}</span>
                <button @click="loading = true; fetch('/api/logout', {method: 'POST'}).then(r => r.json()).then(d => window.location.href = d.redirect)"
                        :disabled="loading"
                        class="flex items-center gap-2 px-4 py-2 bg-red-900/50 hover:bg-red-800/50 text-amber-300 rounded-lg border border-red-700/50 transition-all duration-300 disabled:opacity-50">
                    <svg class="w-4 h-4" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2">
                        <path d="M9 21H5a2 2 0 01-2-2V5a2 2 0 012-2h4M16 17l5-5-5-5M21 12H9"/>
                    </svg>
                    <span x-text="loading ? 'Leaving...' : 'Leave Temple'"></span>
                </button>
            </div>
        </div>
    </header>
    
    <!-- Main content -->
    <main class="relative z-10 max-w-4xl mx-auto px-6 py-16">
        <div class="text-center">
            <!-- Incense bowl -->
            <div class="relative inline-block mb-12">
                <svg class="w-24 h-24 mx-auto" viewBox="0 0 100 100">
                    <ellipse cx="50" cy="75" rx="35" ry="15" fill="#b45309"/>
                    <ellipse cx="50" cy="70" rx="30" ry="12" fill="#78350f"/>
                    <rect x="48" y="30" width="4" height="40" fill="#92400e"/>
                </svg>
                <div class="absolute top-4 left-1/2 transform -translate-x-1/2">
                    <div class="incense" style="animation-delay: 0s">
                        <div class="w-3 h-3 rounded-full bg-gray-400/30"></div>
                    </div>
                    <div class="incense absolute top-0" style="animation-delay: 1s">
                        <div class="w-2 h-2 rounded-full bg-gray-300/20"></div>
                    </div>
                </div>
            </div>
            
            <h2 class="font-chinese text-5xl text-amber-400 mb-4">
                Welcome, Guardian
            </h2>
            <p class="font-temple text-xl text-red-400/80 mb-12">
                The temple awaits your wisdom
            </p>
            
            <div class="backdrop-blur-xl bg-red-950/40 rounded-lg border border-amber-600/30 p-12 max-w-lg mx-auto">
                <svg class="w-32 h-32 mx-auto mb-6 text-amber-600/30" viewBox="0 0 100 100">
                    <circle cx="50" cy="50" r="45" fill="none" stroke="currentColor" stroke-width="2" stroke-dasharray="8 4"/>
                    <text x="50" y="55" text-anchor="middle" fill="currentColor" font-size="12" class="font-chinese">Inner Peace</text>
                </svg>
                <p class="text-amber-300/60 text-lg">
                    Your sanctuary is empty but peaceful.
                </p>
                <p class="text-amber-300/40 text-sm mt-4">
                    The journey of a thousand miles begins with a single step.
                </p>
            </div>
        </div>
    </main>
    
    <!-- Footer -->
    <footer class="relative z-10 border-t border-amber-600/20 mt-auto">
        <div class="max-w-4xl mx-auto px-6 py-6 text-center">
            <p class="text-amber-600/40 text-sm">Dragon Temple - Where legends begin</p>
        </div>
    </footer>
</body>
</html>`
