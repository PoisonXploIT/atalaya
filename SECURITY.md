# Seguridad

## Avisar de un fallo

Usa [un aviso privado de GitHub](https://github.com/PoisonXploIT/atalaya/security/advisories/new), no una incidencia pública.
No adjuntes capturas, informes ni nada de `runs/`: dicen con quién habla tu equipo.

Se corrige la última versión publicada.

## Qué protege Atalaya y cómo

| Riesgo | Qué hace |
|---|---|
| Otra web intenta usar el panel | Solo escucha en `127.0.0.1`, exige un `Host` local con su puerto, comprueba `Origin` y solo acepta JSON |
| Un nombre de la red trae código (SNI, DNS inverso, whois) | La página nunca escribe HTML con datos; política CSP sin `unsafe-inline` |
| Un nombre raro llega a PowerShell | Los textos van en variables de entorno, nunca dentro de la orden |
| Un DNS inverso falso dice ser quien no es | Solo se usa si el nombre lleva de vuelta a la misma dirección |
| Una marca de «Es normal» tapa de más | Se guarda por programa y destino; en dominios compartidos, por el nombre completo |
| Una copia de seguridad manipulada | Se comprueba la huella de cada fichero y no puede escribir fuera de su carpeta |
| Otra página habla con el instalador | Llave de un solo uso, comprobación de `Host` y `Origin` |

## Lo que tienes que saber

- `runs/` y las copias de seguridad **no van cifrados**. Cualquiera con acceso a tu usuario puede leerlos.
- Otro programa que ya corra con tu usuario puede hablar con el panel: no es una defensa contra malware en marcha.
- Los instaladores no están firmados. Comprueba su huella con `HUELLAS.txt`.
- La captura diaria usa Wireshark o `tshark`. Mantenlos al día.
