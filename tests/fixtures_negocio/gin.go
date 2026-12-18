package main

import (
	"encoding/json"

	"github.com/gin-gonic/gin"
	"github.com/golang-jwt/jwt/v5"
)

func rutas(r *gin.Engine, db *gorm.DB) {
	// authz ausente
	r.DELETE("/cuentas/:id", borrar) // ESPERA omega-negocio-go-authz-ausente
	r.PUT("/cuentas/:id", editar)    // ESPERA omega-negocio-go-authz-ausente
}

// IDOR
func ver(c *gin.Context) {
	var cta Cuenta
	db.First(&cta, c.Param("id")) // ESPERA omega-negocio-go-idor
	c.JSON(200, cta)
}

// mass assignment
func alta(c *gin.Context) {
	var u Usuario
	if err := c.ShouldBindJSON(&u); err != nil {
		return
	}
	db.Create(&u) // ESPERA omega-negocio-go-mass-assignment
}

func alta2(w http.ResponseWriter, r *http.Request) {
	var u Usuario
	json.NewDecoder(r.Body).Decode(&u)
	db.Save(&u) // ESPERA omega-negocio-go-mass-assignment
}

// precio del cliente
func orden(c *gin.Context) {
	precio := c.PostForm("precio") // ESPERA omega-negocio-go-precio-cliente
	cant := c.Query("cantidad")    // ESPERA omega-negocio-go-precio-cliente
	_ = precio
	_ = cant
}

// carrera
func retirar(c *gin.Context) {
	var cta Cuenta
	db.Where("usuario = ?", c.GetString("userID")).First(&cta)
	if cta.Saldo >= monto { // ESPERA omega-negocio-go-carrera
		cta.Saldo -= monto
		db.Save(&cta)
	}
}

// salto de estado
func estado(c *gin.Context) {
	var o Orden
	db.Where("id = ? AND duenio = ?", c.Param("id"), c.GetString("userID")).First(&o)
	o.Estado = req.Estado // ESPERA omega-negocio-go-salto-estado
	db.Save(&o)
}

// JWT
func tokens() {
	t1, _ := jwt.NewWithClaims(jwt.SigningMethodHS256, claims).SignedString([]byte("secreto-fijo-1234")) // ESPERA omega-negocio-go-jwt-secreto-fijo
	t2 := jwt.NewWithClaims(jwt.SigningMethodNone, claims)                                              // ESPERA omega-negocio-go-jwt-alg-none
	t3 := jwt.Parse(tok, keyf, jwt.WithValidMethods([]string{"none"}), jwt.UnsafeAllowNoneSignatureType) // ESPERA omega-negocio-go-jwt-alg-none
	t4, _ := jwt.Parse(tok, func(t *jwt.Token) (interface{}, error) {
		return []byte("secreto-fijo-1234"), nil // ESPERA omega-negocio-go-jwt-secreto-fijo
	})
	_, _, _, _ = t1, t2, t3, t4
}

// --- SEGURO
func rutasSeguras(r *gin.Engine, api *gin.RouterGroup) {
	api.Use(requireAuth)
	api.DELETE("/seguro/:id", borrar)
	r.PUT("/seguro2/:id", requireAuth, editar)
}

func verOk(c *gin.Context) {
	var cta Cuenta
	user := c.Get("userID")
	db.First(&cta, c.Param("id"))
	if cta.Duenio != user {
		return
	}
}

func altaOk(c *gin.Context) {
	var dto AltaDTO
	c.ShouldBindJSON(&dto)
	u := Usuario{Nombre: dto.Nombre, Email: dto.Email}
	db.Create(&u)
}

func ordenOk(c *gin.Context) {
	var p Producto
	db.First(&p, body.ProductoID)
	o := Orden{Producto: p.ID, Precio: p.Precio}
	db.Create(&o)
}

func retirarOk(c *gin.Context) {
	db.Transaction(func(tx *gorm.DB) error {
		var cta Cuenta
		tx.Clauses(clause.Locking{Strength: "UPDATE"}).First(&cta)
		if cta.Saldo >= monto {
			cta.Saldo -= monto
		}
		return nil
	})
}

func pagar(c *gin.Context) {
	var o Orden
	if o.Estado != "creada" {
		return
	}
	o.Estado = "pagada"
	db.Save(&o)
}

func tokensOk() {
	s1, _ := token.SignedString([]byte(os.Getenv("JWT_SECRET")))
	_ = s1
}
