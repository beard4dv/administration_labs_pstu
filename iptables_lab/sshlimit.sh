#!/bin/bash

AUTH_LOG="/var/log/auth.log"
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd)"
LOG_FILE="$SCRIPT_DIR/sshlimit.log"

if [ "$EUID" -ne 0 ]; then #проверка su доступа
    echo "[SSHLIMIT ERROR]: запустите скрипт через sudo"
    exit 1
fi

if [ ! -f "$AUTH_LOG" ]; then #проверка наличия auth.log
	echo "[SSHLIMIT ERROR]: файл $AUTH_LOG не найден"
	exit 1
fi

echo "$(date '+%Y-%m-%d %H:%M:%S') [SSHLIMIT INFO]: Start..." | tee -a "$LOG_FILE"

LIMIT=3
declare -A ATTEMPTS #массив попыток адресов
declare -A BLOCKED_IPS	#массив банов адресов

cleanup() { #очискта iptables
	echo
	echo "[SSHLIMIT INFO]: Очистка черного списка IP в iptables..."
	for IP in "${!BLOCKED_IPS[@]}"; do #цикл удаления забаненных айпи из iptables
		iptables -D INPUT -s "$IP" -p tcp --dport 22 -j DROP 2>/dev/null
		echo "[SSHLIMIT INFO]: IP $IP удален из черного списка"
	done
	echo
	echo "[SSHLIMIT INFO]: Очистка правил iptables..."
	sudo iptables -D INPUT -p tcp --dport 22 -j DROP 2>/dev/null
	sudo iptables -D INPUT -p tcp -s 192.168.1.10 --dport 22 -j ACCEPT 2>/dev/null
	sudo iptables -D INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT 2>/dev/null
	echo "[SSHLIMIT INFO]: Правила iptables удалены"
	echo "$(date '+%Y-%m-%d %H:%M:%S') [SSHLIMIT INFO]: Done!" | tee -a "$LOG_FILE"
}
trap cleanup EXIT #выполнить очистку после завершения скрипта
trap 'exit 130' INT
trap 'exit 143' TERM

# правила iptables, не трогаем установленные соединения, разрешаем порт 22 для определенного ip, дропаем все остальные ip
sudo iptables -A INPUT -m conntrack --ctstate ESTABLISHED,RELATED -j ACCEPT
sudo iptables -A INPUT -p tcp -s 192.168.1.10 --dport 22 -j ACCEPT
sudo iptables -A INPUT -p tcp --dport 22 -j DROP

echo
echo "---Примененные правила iptables---"
sudo iptables -L INPUT -n -v --line-numbers

echo
echo "[SSHLIMIT INFO]: для завершения выполнения скрипта жмайте ктрл+с"
echo
echo "---Логи ошибок аутентификации---"

while read -r line; do #цикл обработки файла логов аутентификации
	if [[ "$line" != *"Failed password"* ]]; then #проверка на ошибку аутентификации
		continue
	fi

	if [[ "$line" =~ from[[:space:]]+([0-9]{1,3}\.){3}[0-9]{1,3} ]]; then #получение адреса
		IP="${BASH_REMATCH[0]#from }"
	else
		continue
	fi

	if [[ -n "${BLOCKED_IPS[$IP]:-}" ]]; then #проверка наличие в заблокированных
		continue
	fi

	ATTEMPTS[$IP]=$(( ${ATTEMPTS[$IP]:-0} + 1 )) #подсчет попыток

	echo "$(date '+%Y-%m-%d %H:%M:%S') [ATTEMPT]	IP=$IP: ошибка аутентификации ${ATTEMPTS[$IP]}/$LIMIT" | tee -a "$LOG_FILE"

	if (( ATTEMPTS[$IP] >= LIMIT )); then #проверка кол-ва попыток
		if iptables -I INPUT 1 -s "$IP" -p tcp --dport 22 -j DROP; then #прописываем правило для забаненного ip в iptables
			BLOCKED_IPS[$IP]=1 #добавляем ip в бан массив
			echo "$(date '+%Y-%m-%d %H:%M:%S') [BAN]	IP=$IP заблокирован после $LIMIT ошибок аутентификации" | tee -a "$LOG_FILE"
		else
			echo "[BAN ERROR]: ошибка блокировки IP=$IP" | tee -a "$LOG_FILE"
		fi
	fi

done < <(tail -Fn0 "$AUTH_LOG") #конец цикла с запуском вывода новых строк из auth.log
