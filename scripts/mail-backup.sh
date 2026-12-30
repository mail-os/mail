#!/usr/bin/env bash
set -euo pipefail

MAIL_DIR="${MAIL_DIR:-/opt/mail}"
BACKUP_DIR="${BACKUP_DIR:-${MAIL_DIR}/backups}"
RETAIN_DAYS="${RETAIN_DAYS:-7}"
MAIL_BACKUP_BIN="${MAIL_BACKUP_BIN:-${MAIL_DIR}/mail-server}"
MAIL_BACKUP_ENV_FILE="${MAIL_BACKUP_ENV_FILE-/etc/mail/mail.env}"

[[ "${MAIL_DIR}" == /* && "${MAIL_DIR}" != "/" ]] || {
  echo "mail-backup: MAIL_DIR must be an absolute non-root path" >&2
  exit 1
}
[[ "${BACKUP_DIR}" == /* && "${BACKUP_DIR}" != "/" && "${BACKUP_DIR}" != *"'"* && "${BACKUP_DIR}" != *$'\n'* ]] || {
  echo "mail-backup: BACKUP_DIR must be a safe absolute non-root path" >&2
  exit 1
}

if [[ "${EUID}" -eq 0 ]]; then
  install -d -m 0700 -o root -g root "${BACKUP_DIR}"
else
  install -d -m 0700 "${BACKUP_DIR}"
fi
umask 077

timestamp="$(date -u +%Y%m%d-%H%M%S)"
output="${BACKUP_DIR}/mail-backup-${timestamp}.tgz"
partial="${output}.partial"
env_partial=""
work_dir="$(mktemp -d "${BACKUP_DIR}/.mail-backup-${timestamp}.XXXXXX")"

cleanup() {
  rm -f "${partial}"
  [[ -n "${env_partial}" ]] && rm -f "${env_partial}"
  find "${work_dir}" -depth -delete 2>/dev/null || true
}
trap cleanup EXIT

# The databases can live outside MAIL_DIR. Prints where the server keeps one;
# a relative path starts at MAIL_DIR, as it does for the server.
configured_path() {
  local value=""
  if [[ -f "${MAIL_BACKUP_ENV_FILE}" ]]; then
    value="$(sed -n "s/^$1=//p" "${MAIL_BACKUP_ENV_FILE}" | tail -n 1)"
    value="${value%\"}"
    value="${value#\"}"
  fi
  value="${value:-$2}"
  if [[ "${value}" == /* ]]; then printf '%s' "${value}"; else printf '%s' "${MAIL_DIR}/${value#./}"; fi
}

declare -a snapshots=()
for database in smtp.db caldav.db; do
  if [[ "${database}" == smtp.db ]]; then name=SMTP_DB_PATH; else name=CALDAV_DB_PATH; fi
  source="$(configured_path "${name}" "${database}")"
  if [[ ! -f "${source}" ]]; then
    if [[ "${database}" == smtp.db ]]; then
      echo "mail-backup: there is no mail database at ${source}" >&2
      exit 1
    fi
    echo "mail-backup: no calendar database at ${source}, so none is saved" >&2
    continue
  fi
  sqlite3 -readonly "${source}" ".backup '${work_dir}/${database}'"
  sqlite3 -readonly "${work_dir}/${database}" "PRAGMA quick_check;" \
    | grep -qx ok
  snapshots+=("${database}")
done

if [[ -f "${work_dir}/smtp.db" && -d "${MAIL_DIR}/mail" ]]; then
  "${MAIL_BACKUP_BIN}" backup capture-local "${work_dir}/smtp.db" "${MAIL_DIR}/mail"
fi

# Resolve only top-level deployment symlinks (e.g. /opt/mail/mail -> encrypted
# storage) and archive WITHOUT --dereference so nested Maildir++ symlinks stay
# symlinks instead of duplicating folders or following untrusted symlinks as root.
declare -a tar_args=()
for path in mail dkim forwards.json forwards.sieve cert-backups; do
  if [[ -L "${MAIL_DIR}/${path}" ]]; then
    resolved="$(realpath -e -- "${MAIL_DIR}/${path}")"
    if [[ "$(basename "${resolved}")" == "${path}" ]]; then
      tar_args+=(-C "$(dirname "${resolved}")" "${path}")
    else
      echo "mail-backup: refusing unexpected symlink target for ${path}" >&2
      exit 1
    fi
  elif [[ -e "${MAIL_DIR}/${path}" ]]; then
    tar_args+=(-C "${MAIL_DIR}" "${path}")
  fi
done
if [[ "${#snapshots[@]}" -gt 0 ]]; then
  tar_args+=(-C "${work_dir}" "${snapshots[@]}")
fi

# Reading a message renames it. GNU tar then exits with an error, and what it
# wrote may lack that message, so read everything again. Any other complaint is
# a real failure.
moved='(file changed as we read it|File removed before we read it|Exiting with failure status due to previous errors)$'
errors="${work_dir}/tar-errors"
for attempt in 1 2 3 4 5; do
  # BSD tar otherwise writes AppleDouble entries for extended attributes. A
  # portable extractor can restore those entries as extra Maildir messages.
  if LC_ALL=C COPYFILE_DISABLE=1 tar --exclude='mail/*/._*' --exclude='mail/*/.DS_Store' -czf "${partial}" \
    "${tar_args[@]}" 2>"${errors}"; then
    break
  fi
  if [[ "${attempt}" -eq 5 || ! -s "${errors}" ]] || grep -qvE "${moved}" "${errors}"; then
    cat "${errors}" >&2
    exit 1
  fi
  echo "mail-backup: mail moved while it was read, reading it again" >&2
  sleep "${MAIL_BACKUP_RETRY_DELAY:-2}"
done
tar tzf "${partial}" >/dev/null
chmod 0600 "${partial}"
mv "${partial}" "${output}"

if [[ -f "${MAIL_BACKUP_ENV_FILE}" ]]; then
  env_output="${output%.tgz}.env.tar"
  env_partial="${env_output}.partial"
  COPYFILE_DISABLE=1 tar cf "${env_partial}" -C "$(dirname "${MAIL_BACKUP_ENV_FILE}")" "$(basename "${MAIL_BACKUP_ENV_FILE}")"
  tar tf "${env_partial}" >/dev/null
  chmod 0600 "${env_partial}"
  mv "${env_partial}" "${env_output}"
  env_partial=""
fi

find "${BACKUP_DIR}" -maxdepth 1 -type f \
  \( -name 'mail-backup-*.tgz' -o -name 'mail-backup-*.env.tar' \) \
  -mtime "+${RETAIN_DAYS}" -delete

echo "backup written: ${output} ($(du -h "${output}" | cut -f1))"
