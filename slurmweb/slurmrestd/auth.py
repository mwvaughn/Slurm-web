# Copyright (c) 2025 Rackslab
#
# This file is part of Slurm-web.
#
# SPDX-License-Identifier: MIT

import typing as t
import time
from pathlib import Path
import logging
from dataclasses import dataclass
import subprocess
import pwd
import grp

import jwt

from rfl.authentication.jwt import (
    jwt_validate_expiration,
    JWTBaseManager,
    JWTPrivateKeyFileLoader,
)
from rfl.authentication.errors import JWTDecodeError, JWTPrivateKeyLoaderError

from ..errors import SlurmwebConfigurationError


logger = logging.getLogger(__name__)


@dataclass
class PosixIdentity:
    """POSIX identity information for enriched JWT claims."""

    uid: int
    gid: int
    home: str
    shell: str
    gecos: str
    gids: t.List[int]

    def to_claims(self, username: str, exp: int, iat: int) -> t.Dict[str, t.Any]:
        """Convert to JWT claims dictionary.

        Args:
            username: The Slurm username (sun claim)
            exp: Expiration time in seconds since epoch
            iat: Issued-at time in seconds since epoch

        Returns:
            Dictionary containing all enriched JWT claims
        """
        return {
            "exp": exp,
            "iat": iat,
            "sun": username,
            "uid": self.uid,
            "gid": self.gid,
            "id": {
                "gecos": self.gecos,
                "dir": self.home,
                "shell": self.shell,
                "gids": self.gids,
            },
        }


class SlurmrestdAuthentifier:
    def __init__(
        self,
        method: str,
        jwt_mode: str,
        jwt_user: str,
        jwt_key: Path,
        jwt_lifespan: int,
        jwt_token: t.Optional[str],
        # New parameters for enriched mode
        jwt_key_cmd: t.Optional[str] = None,
        jwt_key_cmd_timeout: int = 30,
        jwt_uid: t.Optional[int] = None,
        jwt_gid: t.Optional[int] = None,
        jwt_home: t.Optional[str] = None,
        jwt_shell: t.Optional[str] = None,
        jwt_gecos: t.Optional[str] = None,
        jwt_gids: t.Optional[t.List[int]] = None,
    ):
        self.method = method
        self.jwt_mode = jwt_mode
        self.jwt_user = jwt_user
        self.jwt_key = jwt_key
        self.jwt_lifespan = jwt_lifespan
        self.jwt_token = None
        self.jwt_manager = None

        # Store enriched mode parameters
        self.jwt_key_cmd = jwt_key_cmd
        self.jwt_key_cmd_timeout = jwt_key_cmd_timeout
        self.jwt_uid = jwt_uid
        self.jwt_gid = jwt_gid
        self.jwt_home = jwt_home
        self.jwt_shell = jwt_shell
        self.jwt_gecos = jwt_gecos
        self.jwt_gids = jwt_gids

        # Initialize enriched mode specific attributes
        self._enriched_key: t.Optional[bytes] = None
        self._posix_identity: t.Optional[PosixIdentity] = None

        # With local authentication, nothing more is needed.
        if self.method == "local":
            return

        # In static mode, check token is defined in configuration and check its validity
        # (format and expiration).
        if self.jwt_mode == "static":
            if not jwt_token:
                raise SlurmwebConfigurationError(
                    "Missing token in configuration for slurmrestd jwt authentication "
                    "in static mode"
                )
            self.jwt_token = jwt_token
            try:
                payload = jwt_validate_expiration(self.jwt_token)
            except JWTDecodeError as err:
                raise SlurmwebConfigurationError(
                    f"Invalid slurmrestd JWT: {err}"
                ) from err
            self.expiration = payload["exp"]
            return

        # In enriched mode, load key and resolve POSIX identity for enriched JWT tokens.
        if self.jwt_mode == "enriched":
            # Load key via jwt_key_cmd (preferred) or jwt_key file
            if self.jwt_key_cmd:
                self._enriched_key = self._load_key_from_command(
                    self.jwt_key_cmd, self.jwt_key_cmd_timeout
                )
            elif self.jwt_key and self.jwt_key.exists():
                try:
                    self._enriched_key = self.jwt_key.read_bytes()
                except (IOError, OSError) as err:
                    raise SlurmwebConfigurationError(
                        f"Unable to load JWT key from file for enriched mode: {err}"
                    ) from err
            else:
                # Raise error if no key source available
                raise SlurmwebConfigurationError(
                    "Missing signing key for enriched JWT mode: configure jwt_key or "
                    "jwt_key_cmd"
                )

            # Resolve POSIX identity (explicit or local lookup)
            self._posix_identity = self._get_posix_identity()

            # Log debug message on successful initialization
            logger.debug(
                "Enriched JWT authentication configured for user %s", self.jwt_user
            )
            return

        # In auto mode, initialize JWT manager to generate tokens dynamically.
        try:
            self.jwt_manager = JWTBaseManager(
                "HS256", JWTPrivateKeyFileLoader(path=self.jwt_key)
            )
        except JWTPrivateKeyLoaderError as err:
            raise SlurmwebConfigurationError(
                f"Unable to load JWT key for slurmrestd authentication: {err}"
            ) from err

    def _generate_token(self) -> str:
        """Generate and return token with Slurm shared JWT signature key in auto
        mode."""
        self.expiration = int(time.time()) + self.jwt_lifespan
        return self.jwt_manager.generate(
            duration=self.jwt_lifespan / 86400, claimset={"sun": self.jwt_user}
        )

    def _generate_enriched_token(self) -> str:
        """Generate JWT with enriched POSIX identity claims.

        This method generates a JWT token containing full POSIX identity information
        for enriched mode authentication with slurmrestd.

        Returns:
            The encoded JWT token string

        Note:
            This method requires self._enriched_key (bytes) and self._posix_identity
            (PosixIdentity) to be set during enriched mode initialization.
        """
        # Get current time for iat claim
        iat = int(time.time())
        # Calculate exp from iat + jwt_lifespan
        exp = iat + self.jwt_lifespan

        # Build claims using PosixIdentity.to_claims()
        claims = self._posix_identity.to_claims(
            username=self.jwt_user,
            exp=exp,
            iat=iat,
        )

        # Sign with HS256 using loaded key
        token = jwt.encode(claims, self._enriched_key, algorithm="HS256")

        # Store expiration for renewal tracking
        self.expiration = exp

        return token

    def _load_key_from_command(self, cmd: str, timeout: int) -> bytes:
        """Execute command and return stdout as signing key.

        Args:
            cmd: The command to execute to retrieve the signing key
            timeout: Timeout in seconds for command execution

        Returns:
            The signing key as bytes from command stdout

        Raises:
            SlurmwebConfigurationError: If command fails or times out
        """
        try:
            result = subprocess.run(
                cmd,
                shell=True,
                capture_output=True,
                timeout=timeout,
                check=False,
            )
            if result.returncode != 0:
                stderr_output = result.stderr.decode().strip()
                raise SlurmwebConfigurationError(
                    f"jwt_key_cmd failed with exit code {result.returncode}: "
                    f"{stderr_output}"
                )
            return result.stdout
        except subprocess.TimeoutExpired:
            raise SlurmwebConfigurationError(
                f"jwt_key_cmd timed out after {timeout} seconds"
            )

    def _resolve_posix_identity(self, username: str) -> PosixIdentity:
        """Resolve POSIX identity from local system.

        Args:
            username: The username to look up in the local system

        Returns:
            PosixIdentity with uid, gid, home, shell, gecos, and supplementary gids

        Raises:
            SlurmwebConfigurationError: If user not found on local system
        """
        try:
            pw_entry = pwd.getpwnam(username)
        except KeyError:
            raise SlurmwebConfigurationError(
                f"User '{username}' not found on local system"
            )

        # Get supplementary group IDs using grp.getgrouplist()
        # This returns all groups the user belongs to, including the primary group
        gids = grp.getgrouplist(username, pw_entry.pw_gid)
        # Remove the primary gid from supplementary list as it's already in the gid field
        supplementary_gids = [g for g in gids if g != pw_entry.pw_gid]

        return PosixIdentity(
            uid=pw_entry.pw_uid,
            gid=pw_entry.pw_gid,
            home=pw_entry.pw_dir,
            shell=pw_entry.pw_shell,
            gecos=pw_entry.pw_gecos,
            gids=supplementary_gids,
        )

    def _get_posix_identity(self) -> PosixIdentity:
        """Get POSIX identity from config or local lookup.

        If explicit identity parameters are configured (jwt_uid is set), use those
        values with defaults applied for optional fields. Otherwise, resolve identity
        from the local system using jwt_user.

        Returns:
            PosixIdentity with uid, gid, home, shell, gecos, and supplementary gids

        Raises:
            SlurmwebConfigurationError: If jwt_uid is set without jwt_gid, or if
                local lookup fails when explicit config is not provided
        """
        # Check if explicit identity config provided (jwt_uid set)
        if self.jwt_uid is not None:
            # Validate jwt_gid is required when jwt_uid is specified
            if self.jwt_gid is None:
                raise SlurmwebConfigurationError(
                    "jwt_gid is required when jwt_uid is specified"
                )

            # Apply defaults for optional fields
            # jwt_home defaults to /home/<jwt_user> if not specified
            home = (
                self.jwt_home
                if self.jwt_home is not None
                else f"/home/{self.jwt_user}"
            )
            # jwt_shell defaults to /bin/bash if not specified
            shell = self.jwt_shell if self.jwt_shell is not None else "/bin/bash"
            # jwt_gecos defaults to jwt_user value if not specified
            gecos = self.jwt_gecos if self.jwt_gecos is not None else self.jwt_user
            # jwt_gids defaults to empty list if not specified
            gids = self.jwt_gids if self.jwt_gids is not None else []

            return PosixIdentity(
                uid=self.jwt_uid,
                gid=self.jwt_gid,
                home=home,
                shell=shell,
                gecos=gecos,
                gids=gids,
            )

        # No explicit config, resolve from local system
        return self._resolve_posix_identity(self.jwt_user)

    def headers(self) -> t.Dict[str, str]:
        """Return dictionary of HTTP headers for authentication to slurmrestd"""
        if self.method == "local":
            return {}

        if self.jwt_mode == "static":
            gap = self.expiration - int(time.time())
            if gap < 0:
                logger.error("Static JWT for slurmrestd authentication is expired")
            elif gap < 3600:
                logger.warning(
                    "Static JWT for slurmrestd authentication will expire soon"
                )
        elif self.jwt_mode == "enriched":
            # Generate token if not exists or near expiration (within 60 seconds)
            if not self.jwt_token:
                logger.info(
                    "Generating new enriched JWT for authentication to slurmrestd"
                )
                self.jwt_token = self._generate_enriched_token()
            else:
                gap = self.expiration - int(time.time())
                if gap < 60:
                    logger.info(
                        "Renewing enriched JWT for authentication to slurmrestd"
                    )
                    self.jwt_token = self._generate_enriched_token()

            # Return headers with Authorization, X-SLURM-USER-TOKEN, X-SLURM-USER-NAME
            return {
                "Authorization": f"Bearer {self.jwt_token}",
                "X-SLURM-USER-TOKEN": self.jwt_token,
                "X-SLURM-USER-NAME": self.jwt_user,
            }
        else:
            # Auto mode
            if not self.jwt_token:
                logger.info("Generating new JWT for authentication to slurmrestd")
                self.jwt_token = self._generate_token()
            gap = self.expiration - int(time.time())
            if gap < 60:
                logger.info("Renewing JWT for authentication to slurmrestd")
                self.jwt_token = self._generate_token()

        return {
            "X-SLURM-USER-NAME": self.jwt_user,
            "X-SLURM-USER-TOKEN": self.jwt_token,
        }
