#!/usr/bin/env escript
main(_) ->
    {ok, _} = application:ensure_all_started(ssh),
    {ok, _} = ssh:daemon(2222, [
        {system_dir, "/app/etc"},
        {user_dir, "/app/etc"},
        {auth_methods, "password"},
        {user_passwords, [{"crucible", "crucible"}]}
    ]),
    receive stop -> ok end.
