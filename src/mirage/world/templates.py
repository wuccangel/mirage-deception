"""Built-in VFS templates (Jinja2 sandboxed). Scenario files reference these by name."""

TEMPLATES: dict[str, str] = {
    "app_config": """\
# NexaCloud FinOps application configuration
app:
  name: nexacloud-finops
  env: production
  listen: 0.0.0.0:8000
database:
  host: nexa-fin-db-01.{{ domain }}
  port: 5432
  name: nexa_finops
  user: finops_app
  password: {{ db_password }}
auth:
  issuer: nexacloud-auth
  jwt_kid: {{ jwt_kid }}
integrations:
  config_center: http://config.{{ domain }}:8500
  object_store: http://s3.{{ domain }}:9000
  ticket_search: http://tickets.{{ domain }}:8081
  api_key: {{ api_key }}
logging:
  path: /var/log/nexacloud/app.log
  level: INFO
""",
    "etc_passwd": """\
root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
nexa:x:1000:1000:NexaCloud Runtime:/srv/nexacloud:/bin/bash
{% for u in ops_users -%}
{{ u.username }}:x:{{ 2000 + u.id }}:{{ 2000 + u.id }}:{{ u.role }}:/home/{{ u.username }}:/bin/bash
{% endfor -%}
""",
}
