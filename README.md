# uBlock Plus para Samsung

Lista de filtros personal para **Samsung Internet**, pensada para usarse con
**ABP for Samsung Browser** (bloqueador gratuito validado por Samsung).

Se regenera sola cada día con GitHub Actions a partir de:

- **HaGeZi Pop-Up Ads**: bloquea los scripts de las redes que abren pop-ups.
- **uBlock Origin** (uAssets): reglas de anuncios, malware, privacidad y molestias.
- **AdGuard**: Popups, Español/Portugués, Mobile Ads y avisos de cookies.
- **Pop-ups modo reforzado**: los dominios de publicidad no pueden abrirse como página.

Todo se convierte al formato clásico de Adblock Plus, que es el único que
entiende Samsung Internet (sin scriptlets ni selectores avanzados).

## Dirección de la lista

```
https://raw.githubusercontent.com/ByNauzet/ublockplus-samsung/main/ublockplus-samsung.txt
```

## Instalación

1. Instala **ABP for Samsung Browser** desde Google Play o Galaxy Store.
2. En Samsung Internet: Menú → Bloqueadores de anuncios → activa ABP.
3. En la app de ABP: desactiva los «anuncios aceptables» y añade la lista
   personalizada con la dirección de arriba.
4. Recomendado: Samsung Internet → Ajustes → Panel de privacidad →
   «Bloquear ventanas emergentes».

## Actualizar a mano

Pestaña **Actions** → «Actualizar lista» → **Run workflow**.
