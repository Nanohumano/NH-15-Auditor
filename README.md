# Auditor — auditoría de tu propia red para la M5Stack Tab5

App para la **M5Stack Tab5** (ESP32-P4, 1280×720) que corre sobre el [ESP32_P4_Launcher](https://github.com/Nanohumano). Audita **tu propia red local** como lo haría un desconocido que acaba de conectarse: busca los aparatos vivos, mira qué puertos tienen abiertos, detecta puntos débiles y te dice, en cristiano, qué arreglar.

🎬 **Vídeo:** https://youtube.com/shorts/Vpi8X6h-CRE

> ⚠️ **Úsalo solo en tu propia red.** Es una herramienta de **hacking ético** para revisar tu casa. Analizar redes ajenas sin permiso es ilegal.

## Qué hace

1. **Barrido** del rango local `/24` con conexiones TCP normales para ver qué hosts están vivos.
2. **Escaneo de puertos** comunes en cada aparato vivo y lectura de banners (servidor web, título, realm RTSP…).
3. **Detecta debilidades**: Telnet, FTP, SMB, MQTT sin cifrar, paneles web sin login o en claro, UPnP, cámaras, vídeo RTSP abierto…
4. Prueba un par de **contraseñas por defecto** muy conocidas en paneles web sencillos (nunca en cámaras, que se bloquean).
5. Lista cada aparato **del más peligroso al más seguro**, con qué hacer en cada uno.
6. Guarda un **informe de texto** en la microSD (`/sd/auditor/informe_FECHA.txt`).

Es **no destructivo**: solo mira y hace conexiones normales. No inunda a ningún host (no hay denegación de servicio) y no prueba claves en las cámaras, así que una pasada automática no te deja fuera de tus propios equipos.

## Seguridad y privacidad

- Funciona **en local**: no envía nada a ningún servidor.
- Los nombres conocidos de aparatos se leen de `/sd/config/centinela.txt` (compartido con la app Centinela) **en el momento**; no hay nada privado dentro del código ni del binario.
- En el vídeo y en la captura de este repo, las **IPs y los nombres de los aparatos** de la red de casa están **tapados**.

## Hardware

- **M5Stack Tab5** (ESP32-P4, pantalla 1280×720) con Wi-Fi.

## Software

- `main.c` — la app completa (barrido, escaneo, auditoría, informe y UI).
- `auditor.papp` — binario listo para copiar en la microSD, carpeta de apps del ESP32_P4_Launcher.
- `icon.png` — icono de la app.
- `version.txt` — versión.
- `auditor.png` — captura de la pantalla de resultados (con IPs y nombres tapados).

## Uso

1. Copia `auditor.papp` e `icon.png` en la carpeta de apps de la microSD del launcher.
2. Abre **Auditor** desde el menú. Arranca solo y hace el barrido.
3. Al terminar, toca cualquier aparato para ver qué tiene abierto y qué arreglar. Botón **Repetir** para volver a pasar.
4. El informe completo queda en `/sd/auditor/`.

## Licencia

MIT © NANOHUMANO LABS. Ver [LICENSE](LICENSE).
