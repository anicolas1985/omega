import { exec } from 'child_process';

class ServicioArchivos {
  comprimir(nombre: string) {
    exec('tar czf out.tgz ' + nombre); // ESPERA omega-ruidoso-js-parametro-publico-comando
  }

  contar(cantidad: string) {
    const n = parseInt(cantidad);
    exec('head -n ' + n + ' log.txt');
  }
}
// --- SEGURO
