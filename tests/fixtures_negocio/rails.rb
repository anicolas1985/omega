require 'jwt'

class CuentasController < ApplicationController
  # authz ausente
  def destroy # ESPERA omega-negocio-rb-authz-ausente
    Cuenta.delete_all
  end

  # IDOR
  def show
    @cuenta = Cuenta.find(params[:id]) # ESPERA omega-negocio-rb-idor
  end

  # mass assignment
  def create
    Usuario.create(params[:usuario]) # ESPERA omega-negocio-rb-mass-assignment
  end

  def perfil
    @u.update(params) # ESPERA omega-negocio-rb-mass-assignment
  end

  # precio del cliente
  def orden
    precio = params[:precio] # ESPERA omega-negocio-rb-precio-cliente
    cant = params[:orden][:cantidad] # ESPERA omega-negocio-rb-precio-cliente
  end

  # carrera
  def retirar
    c = Cuenta.find_by(usuario_id: current_user.id)
    if c.saldo >= params[:monto].to_i # ESPERA omega-negocio-rb-carrera
      c.saldo -= params[:monto].to_i
      c.save
    end
  end

  # salto de estado
  def estado
    o = Orden.find_by(id: 1, duenio_id: current_user.id)
    o.estado = params[:estado] # ESPERA omega-negocio-rb-salto-estado
    o.save
  end
end

# JWT
t1 = JWT.encode(payload, "secreto-fijo-1234", "HS256") # ESPERA omega-negocio-rb-jwt-secreto-fijo
t2 = JWT.decode(token, "secreto-fijo-1234", true, algorithm: "HS256") # ESPERA omega-negocio-rb-jwt-secreto-fijo
t3 = JWT.encode(payload, clave, "none") # ESPERA omega-negocio-rb-jwt-alg-none
t4 = JWT.decode(token, nil, false) # ESPERA omega-negocio-rb-jwt-alg-none

# --- SEGURO
class SeguroController < ApplicationController
  before_action :authenticate_user!

  def destroy
    Cuenta.delete_all
  end

  def show
    @cuenta = current_user.cuentas.find(params[:id])
  end

  def create
    Usuario.create(params.require(:usuario).permit(:nombre, :email))
  end

  def orden
    p = Producto.find(params[:producto_id])
    Orden.create(producto: p, precio: p.precio)
  end

  def retirar
    Cuenta.transaction do
      c = Cuenta.lock.find_by(usuario_id: current_user.id)
      if c.saldo >= params[:monto].to_i
        c.saldo -= params[:monto].to_i
        c.save
      end
    end
  end

  def pagar
    o = Orden.find_by(id: 1, duenio_id: current_user.id)
    return head 409 unless o.estado == "creada"
    o.estado = "pagada"
    o.save
  end
end

s1 = JWT.encode(payload, ENV["JWT_SECRET"], "HS256")
