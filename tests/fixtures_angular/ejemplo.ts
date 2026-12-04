import { Component, ElementRef, SecurityContext } from '@angular/core';
import { DomSanitizer } from '@angular/platform-browser';

@Component({ selector: 'app-demo', template: '<div [innerHTML]="html"></div>' })
export class DemoComponent {
  html = '';
  constructor(private sanitizer: DomSanitizer, private el: ElementRef) {}

  inseguro(dato: string) {
    this.html = this.sanitizer.bypassSecurityTrustHtml(dato);
    this.sanitizer.sanitize(SecurityContext.NONE, dato);
    this.el.nativeElement.innerHTML = dato;
  }

  seguro(dato: string) {
    this.html = this.sanitizer.sanitize(SecurityContext.HTML, dato) ?? '';
    this.el.nativeElement.textContent = dato;
  }
}
