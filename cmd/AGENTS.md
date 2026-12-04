# Instrucciones del proyecto

- No utilizes make, compila directamente con go build
- Localiza la ruta de go desde las variables de environment del sistema o del usuario. En Windows intenta también con GOPATH
- Compila por defecto para linux/amd64
- Compila por defecto sólo aegis-server, salvo que te indiquen lo contrario
- Compila con estas opciones por defecto: -buildvcs=false -trimpath -ldflags -s -w 
