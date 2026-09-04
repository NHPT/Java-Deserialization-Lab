# 使用 WebLogic 自带的基础 Domain 模板创建实验域。
readTemplate("/u01/oracle/middleware/wlserver/common/templates/wls/wls.jar")

# 修改默认管理员账号密码。
# 该账号只用于本地实验环境，不代表 CVE-2015-4852 需要先完成控制台登录。
cd("/Security/base_domain/User/weblogic")
cmo.setPassword("weblogic123")

# 创建单节点 Administration Server，并监听所有容器网卡。
cd("/Server/AdminServer")
cmo.setName("AdminServer")
cmo.setListenPort(7001)
cmo.setListenAddress("0.0.0.0")
# 显式开启 IIOP，T3 仍然使用同一个监听端口，不影响前面的实验。
cmo.setIIOPEnabled(True)

# 将域写入固定目录，start.sh 会从这里启动 WebLogic。
writeDomain("/u01/oracle/domains/base_domain")
closeTemplate()
exit()
