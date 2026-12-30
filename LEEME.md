# Servidor de Norte

Lee WHOOP con tu permiso y se lo pasa a Norte. También mantiene conectados Gmail y Google Calendar.

Todo se hace desde el navegador, también en el móvil. Las claves las pones tú; no las escribas en ningún chat.

## Qué necesitas

- Una cuenta de Cloudflare, conectada a tu GitHub. Basta el plan gratuito.
- Tu cuenta de WHOOP con la suscripción activa.

## Puesta en marcha

En Norte: Ajustes, WHOOP, **Conectar**.

### 1. Crear el servidor

1. Pulsa **Copiar clave** y guárdala también en tu gestor de contraseñas.
2. Pulsa **Cloudflare**, entra y conecta tu GitHub si te lo pide. Marca como privado el repositorio que crea, si te da a elegir.
3. En `NORTE_CLAVE`, borra lo que haya y pega la clave. Deja lo demás igual y despliega.
4. Copia la dirección que acaba en `.workers.dev`.

[![Desplegar en Cloudflare](https://deploy.workers.cloudflare.com/button)](https://deploy.workers.cloudflare.com/?url=https://github.com/Ale-17/norte/tree/main/servidor)

### 2. Dar permiso en WHOOP

1. Pega la dirección en Norte y pulsa **Abrir**.
2. En la página del servidor, pulsa **Crea tu aplicación en WHOOP**. Copia allí la Redirect URL y marca los permisos que indica la página.
3. Vuelve a la página del servidor, pega Client ID, Client Secret y tu clave, y pulsa **Conectar WHOOP**.

Hasta [10 personas](https://developer.whoop.com/docs/developing/app-approval) no hace falta que WHOOP apruebe la aplicación.

### 3. Conectar Norte

Vuelve a Norte y pulsa **Conectar**.

### 4. Gmail y Calendar siempre al día (opcional)

En Norte: Ajustes, Gmail y Google Calendar, **Conectar** o **Actualizar siempre solo**.

1. En tu cliente de Google, añade la dirección que indica Norte en «URIs de redireccionamiento autorizados». Acaba en `/google/vuelta`.
2. En Google Auth Platform, Público, pulsa **Publicar aplicación**. En pruebas, [Google corta el permiso a los 7 días](https://developers.google.com/identity/protocols/oauth2#expiration).
3. Copia tu clave, abre la página del servidor, pega el ID, el secreto del cliente y la clave, y pulsa **Conectar Google**. Google avisa de que no ha verificado la aplicación: es la tuya.
4. Vuelve a Norte y pulsa **Conectar**.

### Sin el botón de Cloudflare

Crea un Worker, pega `worker.js`, añade una base D1 con el nombre `DB` y el secreto `NORTE_CLAVE`. Lo demás es igual.

### Desde Claude (opcional)

El servidor también ofrece `/mcp` para un conector propio de Claude: nombre **WHOOP Norte** y `NORTE_CLAVE` como **Authorization: Bearer**. El chat donde lo actives puede leer tus datos.

## Qué guarda y quién lo ve

- El servidor guarda solo las credenciales de WHOOP y Google, cifradas. No guarda ni registra datos de salud, porque los [términos de WHOOP](https://developer.whoop.com/api-terms-of-use) prohíben las copias permanentes.
- Norte lee los últimos 30 días al abrirse, y otros periodos al comparar. Los tiene en memoria. No van a la base de datos, a la copia de seguridad ni al asistente de Norte. Sin conexión no se ven.
- El correo y el calendario van de Google a tu móvil sin pasar por el servidor. El permiso es solo de lectura.
- Los datos de WHOOP pasan por Cloudflare para llegar a la app. Solo los puede leer Norte, desde su dirección y con la clave.
- Para los avisos guarda, cifradas, la dirección que da el navegador y las horas. No sabe de qué es cada aviso: el texto está en el móvil.
- Las copias de seguridad llegan cifradas desde el móvil. El código que las abre no pasa por el servidor. Guarda las de los siete últimos días con copia y la última de cada uno de los seis últimos meses. No llevan fotos ni lo que se lee de WHOOP. Si cambias `NORTE_CLAVE`, las copias siguen sirviendo.
- La dirección y la clave se guardan solo en el móvil. No van en la copia de seguridad.
- Quien tenga tu `NORTE_CLAVE` puede leer tus datos de WHOOP y, si lo conectas, tu correo y tu calendario. Si crees que se ha filtrado, cámbiala en Cloudflare. Después hay que repetir los pasos 2 y 4.

## Actualizar el servidor

Cloudflare creó en tu GitHub una copia de esta carpeta. Si Norte dice «Actualiza tu servidor», cambia allí `worker.js` por el de aquí: se despliega solo. No toques `wrangler.jsonc`, que lleva el número de tu base de datos.

## Desconectar

1. En Norte: Ajustes, WHOOP, **Desconectar**. Deja de leer.
2. En `https://TU-SERVIDOR/conectar`: **Desconectar**. Retira el permiso en WHOOP y borra las credenciales.
3. Google: en Norte, **Desconectar**, o en `https://TU-SERVIDOR/google`.
4. Si no lo vas a usar más, borra el Worker, la base de datos y la aplicación de WHOOP.

Cloudflare permite [recuperar la base de los últimos 7 días](https://developers.cloudflare.com/d1/reference/time-travel/) en el plan gratuito. Las credenciales borradas siguen cifradas en ese historial, pero ya no sirven si WHOOP confirmó la retirada.

## Sin comprobar

- El permiso de Google con una cuenta real.
- Que cada lectura quepa en los 10 ms de cálculo del plan gratuito de Cloudflare.
