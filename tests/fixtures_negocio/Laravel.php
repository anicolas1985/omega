<?php
use Firebase\JWT\JWT;
use Firebase\JWT\Key;
use Illuminate\Support\Facades\Route;
use Illuminate\Support\Facades\DB;

// authz ausente
Route::delete('/cuentas/{id}', [CuentaController::class, 'destroy']); // ESPERA omega-negocio-php-authz-ausente
Route::put('/cuentas/{id}', [CuentaController::class, 'update']); // ESPERA omega-negocio-php-authz-ausente

class CuentaController extends Controller
{
    // IDOR
    public function show($id)
    {
        return Cuenta::findOrFail($id); // ESPERA omega-negocio-php-idor
    }

    // mass assignment
    public function store(Request $request)
    {
        return Usuario::create($request->all()); // ESPERA omega-negocio-php-mass-assignment
    }

    public function perfil(Request $request, Usuario $u)
    {
        $u->update($request->all()); // ESPERA omega-negocio-php-mass-assignment
    }

    // precio del cliente
    public function orden(Request $request)
    {
        $precio = $request->input('precio'); // ESPERA omega-negocio-php-precio-cliente
        $cant = $_POST['cantidad']; // ESPERA omega-negocio-php-precio-cliente
        return [$precio, $cant];
    }

    // carrera
    public function retirar(Request $request)
    {
        $c = Cuenta::where('usuario_id', auth()->id())->first();
        if ($c->saldo >= $request->monto) { // ESPERA omega-negocio-php-carrera
            $c->saldo = $c->saldo - $request->monto;
            $c->save();
        }
    }

    // salto de estado
    public function estado(Request $request, $oid)
    {
        $o = Orden::where('id', $oid)->where('duenio_id', auth()->id())->first();
        $o->estado = $request->input('estado'); // ESPERA omega-negocio-php-salto-estado
        $o->save();
    }
}

// JWT
$t1 = JWT::encode($payload, 'secreto-fijo-1234', 'HS256'); // ESPERA omega-negocio-php-jwt-secreto-fijo
$t2 = JWT::decode($jwt, new Key('secreto-fijo-1234', 'HS256')); // ESPERA omega-negocio-php-jwt-secreto-fijo
$t3 = JWT::encode($payload, $clave, 'none'); // ESPERA omega-negocio-php-jwt-alg-none
$t4 = JWT::decode($jwt, $clave, ['HS256', 'none']); // ESPERA omega-negocio-php-jwt-alg-none

// --- SEGURO
Route::delete('/seguro/{id}', [CuentaController::class, 'destroy'])->middleware('auth');
Route::middleware(['auth', 'can:admin'])->group(function () {
    Route::put('/seguro2/{id}', [CuentaController::class, 'update']);
});

class SeguroController extends Controller
{
    public function show($id)
    {
        $c = Cuenta::findOrFail($id);
        $this->authorize('view', $c);
        return $c;
    }

    public function mia($id)
    {
        return Cuenta::where('id', $id)->where('duenio_id', auth()->id())->first();
    }

    public function store(Request $request)
    {
        return Usuario::create($request->only(['nombre', 'email']));
    }

    public function orden(Request $request)
    {
        $p = Producto::findOrFail($request->input('producto_id'));
        return Orden::create(['producto_id' => $p->id, 'precio' => $p->precio]);
    }

    public function retirar(Request $request)
    {
        DB::transaction(function () use ($request) {
            $c = Cuenta::where('usuario_id', auth()->id())->lockForUpdate()->first();
            if ($c->saldo >= $request->monto) {
                $c->saldo = $c->saldo - $request->monto;
                $c->save();
            }
        });
    }

    public function pagar(Request $request, $oid)
    {
        $o = Orden::where('id', $oid)->where('duenio_id', auth()->id())->first();
        if ($o->estado !== 'creada') {
            abort(409);
        }
        $o->estado = 'pagada';
        $o->save();
    }
}

$s1 = JWT::encode($payload, env('JWT_SECRET'), 'HS256');
