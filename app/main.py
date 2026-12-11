"""LAB_ROLE に応じて、3つの教材用サービスのどれかを起動する。"""
import os
import sys

ROLE = os.environ.get("LAB_ROLE", "")

if ROLE == "directory":
    import directory_service as service
elif ROLE == "servers":
    import host_service as service
elif ROLE == "vpn":
    import vpn_gateway as service
else:
    sys.exit("LAB_ROLE must be one of: directory, servers, vpn")

service.main()
