#!/usr/bin/env bash

set -eu

V=${V:-""}
if [ "$V" != '0' ]; then
    set -x
fi

cd "$(dirname "$0")/../.."

# Don't spawn a nested cilium-builder container if we're already running in one.
if [ "${IN_CILIUM_BUILDER_CONTAINER:-}" = "1" ]; then
	exec "$@"
fi

CILIUM_BUILDER_IMAGE=$(cat images/cilium/Dockerfile | grep '^ARG CILIUM_BUILDER_IMAGE=' | cut -d '=' -f 2)

GO="$(which go 2> /dev/null || :)"

USERID=$(id -u)
GROUPID=$(id -g)
if [ "$USERID" -eq 0 ] || [ "$GROUPID" -eq 0 ]; then
	echo "Running builder.sh with root privileges is not supported, run it as a regular user." 1>&2
	exit 1
fi
USER_OPTION=(--user "$USERID:$GROUPID")
USER_PATH="/home/ubuntu"
CHOWN_FLAGS=("--no-dereference")
if [ "$V" != '0' ]; then
    CHOWN_FLAGS+=("--changes")
fi

# Ensure that the GOCACHE and GOMODCACHE directories exist, create as the
# current user if not: Docker would create it as root if they don't exist, and
# it wouldn't be writable by the user inside the container.

MOUNT_GOCACHE_DIR=()
if [ -n "${BUILDER_GOCACHE_DIR:-}" ]; then
	MOUNT_GOCACHE_DIR=(-v "${BUILDER_GOCACHE_DIR}:${USER_PATH}/.cache/go-build")
	mkdir -p "$BUILDER_GOCACHE_DIR"
elif [ -n "${GO}" ]; then
	GOCACHE=$("$GO" env GOCACHE)
	MOUNT_GOCACHE_DIR=(-v "$GOCACHE:$USER_PATH/.cache/go-build")
	mkdir -p "$GOCACHE"
fi

MOUNT_GOMODCACHE_DIR=()
if [ -n "${BUILDER_GOMODCACHE_DIR:-}" ]; then
	MOUNT_GOMODCACHE_DIR=(-v "${BUILDER_GOMODCACHE_DIR}:/go/pkg/mod")
	mkdir -p "$BUILDER_GOMODCACHE_DIR"
elif [ -n "${GO}" ]; then
	GOMODCACHE=$("$GO" env GOMODCACHE)
	MOUNT_GOMODCACHE_DIR=(-v "$GOMODCACHE:/go/pkg/mod")
	mkdir -p "$GOMODCACHE"
fi

MOUNT_CCACHE_DIR=()
LOCAL_CCACHE_DIR=$(ccache -k cache_dir 2> /dev/null || :)
if [ -n "${BUILDER_CCACHE_DIR:-}" ]; then
	MOUNT_CCACHE_DIR=(-v "$BUILDER_CCACHE_DIR:$USER_PATH/.cache/ccache")
	mkdir -p "$BUILDER_CCACHE_DIR"
elif [ -d "$LOCAL_CCACHE_DIR" ]; then
	MOUNT_CCACHE_DIR=(-v "$LOCAL_CCACHE_DIR:$USER_PATH/.cache/ccache")
fi

# Docker create normally pulls a missing image implicitly. Pull it explicitly
# to retry transient download failures, then disable pulling during creation.
if ! docker image inspect "$CILIUM_BUILDER_IMAGE" >/dev/null 2>&1; then
	for attempt in 1 2 3; do
		if docker pull "$CILIUM_BUILDER_IMAGE"; then
			break
		fi
		if [ "$attempt" -eq 3 ]; then
			echo "Builder image pull failed after $attempt attempts" >&2
			exit 1
		fi
		delay=$((attempt * 5))
		echo "Builder image pull attempt $attempt/3 failed; retrying in ${delay}s..." >&2
		sleep "$delay"
	done
fi

set +u # Workaround for macOS and BASH 3.2 that treats an empty array as "unbound variable".
CONTAINER=$(docker create --pull=never \
	"${MOUNT_GOCACHE_DIR[@]}" \
	"${MOUNT_GOMODCACHE_DIR[@]}" \
	"${MOUNT_CCACHE_DIR[@]}" \
	-v "$PWD":/go/src/github.com/cilium/cilium \
	-w /go/src/github.com/cilium/cilium \
	"$CILIUM_BUILDER_IMAGE" \
	sleep infinity
)
set -u # End workaround for macOS and BASH 3.2.

trap 'docker rm -f "$CONTAINER"' EXIT
docker start "$CONTAINER"

EXISTING_GROUP=$(docker exec "$CONTAINER" getent group "$GROUPID" || :)
if [ -n "$EXISTING_GROUP" ] && [ "${EXISTING_GROUP%%:*}" != "ubuntu" ]; then
	echo "Group exists in the container, trying to reassign ID: $EXISTING_GROUP"
	NEW_GID=
	for gid in $(seq 1 999); do
		# groupmod fails if $gid is already in use.
		docker exec "$CONTAINER" groupmod -g "$gid" "${EXISTING_GROUP%%:*}" || continue
		docker exec "$CONTAINER" find / -xdev \
			-path /go -prune -o \
			-path /home -prune -o \
			-exec chown -hc --from=":$GROUPID" ":${EXISTING_GROUP%%:*}" {} +
		NEW_GID="$gid"
		break
	done
	if [ -n "$NEW_GID" ]; then
		echo "Reassigned group ${EXISTING_GROUP%%:*} to ID $NEW_GID"
	else
		echo "Failed to find an unused GID for group ${EXISTING_GROUP%%:*}"
		exit 1
	fi
fi
EXISTING_USER=$(docker exec "$CONTAINER" getent passwd "$USERID" || :)
if [ -n "$EXISTING_USER" ] && [ "${EXISTING_USER%%:*}" != "ubuntu" ]; then
	echo "User exists in the container, trying to reassign ID: $EXISTING_USER"
	NEW_UID=
	for uid in $(seq 1 999); do
		# usermod fails if $uid is already in use.
		docker exec "$CONTAINER" usermod -u "$gid" "${EXISTING_USER%%:*}" || continue
		# usermod only chowns inside the home directory. System users can own files elsewhere.
		docker exec "$CONTAINER" find / -xdev \
			-path /go -prune -o \
			-path /home -prune -o \
			-exec chown -hc --from="$USERID" "${EXISTING_USER%%:*}" {} +
		NEW_UID="$uid"
		break
	done
	if [ -n "$NEW_UID" ]; then
		echo "Reassigned user ${EXISTING_USER%%:*} to ID $NEW_UID"
	else
		echo "Failed to find an unused UID for user ${EXISTING_USER%%:*}"
		exit 1
	fi
fi

docker exec "$CONTAINER" groupmod -g "$GROUPID" ubuntu
# usermod fixes UIDs, but GIDs need to be fixed manually.
docker exec "$CONTAINER" chown --recursive "${CHOWN_FLAGS[@]}" --from=:1000 :ubuntu /home/ubuntu
if [ "$V" = '0' ]; then
	docker exec "$CONTAINER" usermod -u "$USERID" ubuntu >/dev/null
else
	docker exec "$CONTAINER" usermod -u "$USERID" ubuntu
fi
docker exec "$CONTAINER" mkdir -p /home/ubuntu/.cache
docker exec "$CONTAINER" chown "${CHOWN_FLAGS[@]}" ubuntu:ubuntu /home/ubuntu/.cache
docker exec "${USER_OPTION[@]}" -e IN_CILIUM_BUILDER_CONTAINER=1 ${DOCKER_ARGS:+$DOCKER_ARGS} "$CONTAINER" "$@"
