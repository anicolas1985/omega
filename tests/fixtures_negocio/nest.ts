import { Controller, Get, Post, Put, Delete, Param, Body, UseGuards } from '@nestjs/common';

@Controller('cuentas')
export class CuentasController {
  constructor(private repo: Repository<Cuenta>, private ordenes: Repository<Orden>) {}

  // authz ausente
  @Delete(':id') // ESPERA omega-negocio-ts-authz-ausente
  borrar(@Param('id') id: string) { return this.repo.delete(id); } // ESPERA omega-negocio-ts-idor

  @Put(':id') // ESPERA omega-negocio-ts-authz-ausente
  editar(@Param('id') id: string, @Body() dto: CuentaDto) { return null; }

  // IDOR
  @Get(':id')
  ver(@Param('id') id: string) {
    return this.repo.findOne(id); // ESPERA omega-negocio-ts-idor
  }

  // mass assignment
  @Post()
  alta(@Body() u: UsuarioEntity) { return this.repo.save(u); } // ESPERA omega-negocio-ts-mass-assignment

  // precio del cliente
  @Post('orden')
  orden(@Body('precio') precio: number) { return precio; } // ESPERA omega-negocio-ts-precio-cliente

  // JWT
  firmar() {
    return JwtModule.register({ secret: 'clave-fija-1234' }); // ESPERA omega-negocio-ts-jwt-secreto-fijo
  }
}

// --- SEGURO
@UseGuards(AuthGuard)
@Controller('seguras')
export class SeguraController {
  constructor(private repo: Repository<Cuenta>) {}

  @Delete(':id')
  borrar(@Param('id') id: string, @Req() req: any) { return this.repo.delete({ id, duenio: req.user.id }); }

  @Get(':id')
  ver(@Param('id') id: string, @Req() req: any) {
    return this.repo.findOne({ where: { id, duenio: req.user.id } });
  }

  @Post()
  alta(@Body() u: UsuarioDto) { return this.repo.save(u); }

  @Post('orden')
  orden(@Body('productoId') productoId: string) { return productoId; }

  firmar(cfg: ConfigService) {
    return JwtModule.register({ secret: cfg.get('JWT_SECRET') });
  }
}

@Controller('otras')
export class OtraController {
  @UseGuards(RolesGuard)
  @Put(':id')
  editar(@Param('id') id: string) { return null; }
}
