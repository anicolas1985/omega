export class Dom {
  constructor(private el: HTMLElement) {}

  limpiar() {
    this.el.innerHTML = '';
    this.el.innerHTML = "<b>fijo</b>";
  }

  inseguro(dato: string) {
    this.el.innerHTML = dato; // ESPERA omega-angular-innerhtml-directo
  }
}
