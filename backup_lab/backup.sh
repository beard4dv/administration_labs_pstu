#!/bin/bash

if [ "$#" -ne 1 ]; then
	echo "ERROR: необходимо указать путь к каталогу"
	exit 1
fi

DIR="$1"

if [[ "$DIR" != /* ]]; then
	echo "ERROR: необходимо указать абсолютный путь"
	exit 1
fi

if [ ! -d "$DIR" ]; then
	echo "ERROR: указанный объект не является каталогом"
	exit 1
fi

BACKUPS="$HOME/backups"
mkdir -p "$BACKUPS"
DATE=$(date +"%Y-%m-%d_%H-%M-%S")
ARCHIVE="$BACKUPS/$DATE.tgz"

if tar -czf "$ARCHIVE" -C "$(dirname "$DIR")" "$(basename "$DIR")"; then
	echo "OK! Резервная копия успешно создана: $ARCHIVE"
else
	echo "ERROR: не удалось создать архив"
	rm -f "$ARCHIVE"
	exit 1
fi

# отправка архива по sftp, перед этим была настроена аутентификация по ключу (для работы с автозапуском)
USER="beardsftp"
HOST="127.0.0.1"
DIR_SFTP="/home/beardsftp/backups"

if sftp -i /home/Beard/.ssh/sftp_backup -b - "$USER@$HOST" <<EOF
cd "$DIR_SFTP"
put "$ARCHIVE"
bye
EOF
then
	echo "OK! Архив отправлен по SFTP на сервер"
else
	echo "ERROR: не удалось отправить архив"
	exit 1
fi
