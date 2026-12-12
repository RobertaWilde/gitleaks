package rules

import (
	"fmt"
	"strings"

	"github.com/zricethezav/gitleaks/v8/cmd/generate/config/utils"
	"github.com/zricethezav/gitleaks/v8/config"
	"github.com/zricethezav/gitleaks/v8/regexp"
)

const multilingualSecretPattern = `[\w.=-]{12,150}|[A-Za-z0-9+/]{16,}={0,3}`

type multilingualRuleSpec struct {
	ID            string
	Language      string
	Labels        []string
	Keywords      []string
	PasswordLabel string
	KeyLabel      string
}

var multilingualRuleSpecs = []multilingualRuleSpec{
	{
		ID:            "multilingual-ja-credential",
		Language:      "Japanese",
		PasswordLabel: "パスワード",
		KeyLabel:      "APIキー",
		Labels: []string{
			`パスワード`, `APIキー`, `アクセストークン`, `認証トークン`,
			`シークレット`, `認証情報`, `資格情報`, `ログイン情報`,
		},
		Keywords: []string{
			"パスワード", "apiキー", "アクセストークン", "認証トークン",
			"シークレット", "認証情報", "資格情報", "ログイン情報",
		},
	},
	{
		ID:            "multilingual-ko-credential",
		Language:      "Korean",
		PasswordLabel: "비밀번호",
		KeyLabel:      "API 키",
		Labels: []string{
			`비밀번호`, `API키`, `API\s*키`, `액세스토큰`, `액세스\s*토큰`,
			`인증토큰`, `인증\s*토큰`, `시크릿`, `자격증명`, `자격\s*증명`,
			`로그인정보`, `로그인\s*정보`,
		},
		Keywords: []string{
			"비밀번호", "api키", "api 키", "액세스토큰", "액세스 토큰",
			"인증토큰", "인증 토큰", "시크릿", "자격증명", "자격 증명",
			"로그인정보", "로그인 정보",
		},
	},
	{
		ID:            "multilingual-zh-cn-credential",
		Language:      "Simplified Chinese",
		PasswordLabel: "密码",
		KeyLabel:      "访问令牌",
		Labels: []string{
			`密码`, `口令`, `密钥`, `登录密码`, `访问令牌`, `访问凭证`,
			`身份凭证`, `凭据`, `凭证`, `令牌`,
		},
		Keywords: []string{
			"密码", "口令", "密钥", "登录密码", "访问令牌", "访问凭证",
			"身份凭证", "凭据", "凭证", "令牌",
		},
	},
	{
		ID:            "multilingual-zh-tw-credential",
		Language:      "Traditional Chinese",
		PasswordLabel: "密碼",
		KeyLabel:      "存取權杖",
		Labels: []string{
			`密碼`, `口令`, `密鑰`, `登入密碼`, `存取權杖`, `存取令牌`,
			`存取憑證`, `身分憑證`, `憑據`, `憑證`, `權杖`,
		},
		Keywords: []string{
			"密碼", "口令", "密鑰", "登入密碼", "存取權杖", "存取令牌",
			"存取憑證", "身分憑證", "憑據", "憑證", "權杖",
		},
	},
	{
		ID:            "multilingual-ru-credential",
		Language:      "Russian",
		PasswordLabel: "пароль",
		KeyLabel:      "API-ключ",
		Labels: []string{
			`пароль`, `api[\s-]?ключ`, `ключ\s*доступа`, `токен\s*доступа`,
			`токен`, `секрет`, `уч[её]тные\s*данные`,
		},
		Keywords: []string{
			"пароль", "api-ключ", "api ключ", "ключ доступа",
			"токен доступа", "токен", "секрет", "учетные данные", "учётные данные",
		},
	},
	{
		ID:            "multilingual-de-credential",
		Language:      "German",
		PasswordLabel: "Passwort",
		KeyLabel:      "API-Schlüssel",
		Labels: []string{
			`Passwort`, `Kennwort`, `API-Schlüssel`, `Zugriffsschlüssel`,
			`Zugriffstoken`, `Geheimnis`, `Anmeldedaten`,
		},
		Keywords: []string{
			"passwort", "kennwort", "api-schlüssel", "zugriffsschlüssel",
			"zugriffstoken", "geheimnis", "anmeldedaten",
		},
	},
	{
		ID:            "multilingual-fr-credential",
		Language:      "French",
		PasswordLabel: "mot de passe",
		KeyLabel:      "clé API",
		Labels: []string{
			`mot\s*de\s*passe`, `motdepasse`, `cl[ée]\s*API`,
			`jeton\s*d['’]accès`, `jeton`, `identifiants`,
			`informations\s*d['’]identification`,
		},
		Keywords: []string{
			"mot de passe", "motdepasse", "clé api", "cle api",
			"jeton d'accès", "jeton", "identifiants", "informations d'identification",
		},
	},
	{
		ID:            "multilingual-es-credential",
		Language:      "Spanish",
		PasswordLabel: "contraseña",
		KeyLabel:      "clave API",
		Labels: []string{
			`contrase[ñn]a`, `clave\s*API`, `clave`, `token\s*de\s*acceso`,
			`secreto`, `credenciales`,
		},
		Keywords: []string{
			"contraseña", "contrasena", "clave api", "clave",
			"token de acceso", "secreto", "credenciales",
		},
	},
	{
		ID:            "multilingual-pt-credential",
		Language:      "Portuguese",
		PasswordLabel: "senha",
		KeyLabel:      "chave API",
		Labels: []string{
			`senha`, `chave\s*API`, `chave`, `token\s*de\s*acesso`,
			`segredo`, `credenciais`,
		},
		Keywords: []string{
			"senha", "chave api", "chave", "token de acesso",
			"segredo", "credenciais",
		},
	},
	{
		ID:            "multilingual-ar-credential",
		Language:      "Arabic",
		PasswordLabel: "كلمة المرور",
		KeyLabel:      "مفتاح API",
		Labels: []string{
			`كلمة\s*المرور`, `مفتاح\s*API`, `مفتاح`, `رمز\s*الوصول`,
			`رمز`, `سر`, `بيانات\s*الاعتماد`, `معلومات\s*تسجيل\s*الدخول`,
		},
		Keywords: []string{
			"كلمة المرور", "كلمةالمرور", "مفتاح api", "مفتاح",
			"رمز الوصول", "رمز", "سر", "بيانات الاعتماد", "معلومات تسجيل الدخول",
		},
	},
	{
		ID:            "multilingual-hi-credential",
		Language:      "Hindi",
		PasswordLabel: "पासवर्ड",
		KeyLabel:      "एपीआई कुंजी",
		Labels: []string{
			`पासवर्ड`, `एपीआई\s*कुंजी`, `एक्सेस\s*टोकन`, `टोकन`,
			`गुप्त\s*कुंजी`, `प्रमाण\s*पत्र`,
		},
		Keywords: []string{
			"पासवर्ड", "एपीआई कुंजी", "एक्सेस टोकन", "टोकन",
			"गुप्त कुंजी", "प्रमाण पत्र",
		},
	},
	{
		ID:            "multilingual-th-credential",
		Language:      "Thai",
		PasswordLabel: "รหัสผ่าน",
		KeyLabel:      "คีย์ API",
		Labels: []string{
			`รหัสผ่าน`, `คีย์\s*API`, `โทเค็นการเข้าถึง`, `โทเค็น`,
			`ความลับ`, `ข้อมูลประจำตัว`,
		},
		Keywords: []string{
			"รหัสผ่าน", "คีย์ api", "โทเค็นการเข้าถึง", "โทเค็น",
			"ความลับ", "ข้อมูลประจำตัว",
		},
	},
	{
		ID:            "multilingual-tr-credential",
		Language:      "Turkish",
		PasswordLabel: "şifre",
		KeyLabel:      "API anahtarı",
		Labels: []string{
			`şifre`, `parola`, `API\s*anahtarı`, `anahtar`,
			`erişim\s*belirteci`, `belirteç`, `gizli`, `kimlik\s*bilgileri`,
		},
		Keywords: []string{
			"şifre", "parola", "api anahtarı", "anahtar",
			"erişim belirteci", "belirteç", "gizli", "kimlik bilgileri",
		},
	},
	{
		ID:            "multilingual-id-credential",
		Language:      "Indonesian and Malay",
		PasswordLabel: "kata sandi",
		KeyLabel:      "kunci API",
		Labels: []string{
			`kata\s*sandi`, `sandi`, `kunci\s*API`, `token\s*akses`,
			`rahasia`, `kredensial`,
		},
		Keywords: []string{
			"kata sandi", "sandi", "kunci api", "token akses",
			"rahasia", "kredensial",
		},
	},
	{
		ID:            "multilingual-vi-credential",
		Language:      "Vietnamese",
		PasswordLabel: "mật khẩu",
		KeyLabel:      "khóa API",
		Labels: []string{
			`mật\s*khẩu`, `khóa\s*API`, `token\s*truy\s*cập`,
			`bí\s*mật`, `thông\s*tin\s*xác\s*thực`,
		},
		Keywords: []string{
			"mật khẩu", "khóa api", "token truy cập",
			"bí mật", "thông tin xác thực",
		},
	},
}

var multilingualFalsePositives = []string{
	`パスワード = "password"`,
	`密码 = "123456"`,
	`비밀번호 = "abc"`,
	`Passwort = "abcdefghijklmnop"`,
	`mot de passe : votre mot de passe ici`,
	`contraseña = "contraseña"`,
	`このパスワードは安全ではありません`,
	`APIキーの取得方法を確認してください`,
	`위 내용은 비밀번호를 변경하는 방법입니다`,
	`请妥善保管您的密码和密钥`,
	`Это инструкция по смене пароля`,
}

// MultilingualCredentials returns language-specific credential rules.
// Keeping each language in a separate small rule lets the keyword prefilter
// skip unrelated language patterns and keeps regex evaluation cheap.
func MultilingualCredentials() []*config.Rule {
	rules := make([]*config.Rule, 0, len(multilingualRuleSpecs))
	truePositiveSecret := "Mq8Xz2Kp7Vn4Qw6Rt9Yb"

	for _, spec := range multilingualRuleSpecs {
		rule := config.Rule{
			RuleID:      spec.ID,
			Description: fmt.Sprintf("Detects %s credential assignments labeled in a non-English language.", spec.Language),
			Regex:       utils.GenerateDirectLabelRegex(spec.Labels, multilingualSecretPattern, true),
			Entropy:     3.5,
			Keywords:    spec.Keywords,
			Tags:        []string{"multilingual", strings.ToLower(strings.ReplaceAll(spec.Language, " ", "-"))},
			Allowlists: []*config.Allowlist{
				{
					Regexes: []*regexp.Regexp{
						regexp.MustCompile(`^[a-zA-Z_.-]+$`),
					},
				},
			},
		}

		truePositives := []string{
			fmt.Sprintf(`%s = "%s"`, spec.PasswordLabel, truePositiveSecret),
			fmt.Sprintf(`%s: %s`, spec.KeyLabel, truePositiveSecret),
		}
		rules = append(rules, utils.Validate(rule, truePositives, multilingualFalsePositives))
	}

	return rules
}
