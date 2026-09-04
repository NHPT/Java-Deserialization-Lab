# WebLogic 12.1.3 和 JDK 7u80 都是旧版 x86_64 组件。
# 在 Apple Silicon 上通过 linux/amd64 模拟运行。
FROM --platform=linux/amd64 oraclelinux:7

ENV MW_HOME=/u01/oracle/middleware \
    WLS_HOME=/u01/oracle/middleware/wlserver \
    DOMAIN_HOME=/u01/oracle/domains/base_domain \
    JAVA_HOME=/opt/java/jdk1.7.0_80 \
    PATH=/opt/java/jdk1.7.0_80/bin:$PATH

ARG JDK_TARBALL=jdk-7u80-linux-x64.tar.gz

# 创建安装目录；后续所有安装文件都来自本地实验目录。
RUN mkdir -p /u01/oracle /u01/software /opt/java

COPY ${JDK_TARBALL} /u01/software/
COPY fmw_12.1.3.0.0_wls.jar /u01/software/
COPY wls.rsp /u01/software/
COPY oraInst.loc /u01/software/
COPY create_domain.py /u01/software/
COPY start.sh /u01/software/

# 解压 JDK、创建非 root 的 WebLogic 用户，并设置目录权限。
RUN tar -xzf /u01/software/${JDK_TARBALL} -C /opt/java \
    && useradd --create-home --shell /bin/bash oracle \
    && chown -R oracle:oracle /u01

USER oracle

# 静默安装 WebLogic，然后用 WLST 创建单节点 Domain。
RUN java -Xmx1024m \
      -jar /u01/software/fmw_12.1.3.0.0_wls.jar \
      -silent \
      -ignoreSysPrereqs \
      -responseFile /u01/software/wls.rsp \
      -invPtrLoc /u01/software/oraInst.loc \
    && . /u01/oracle/middleware/wlserver/server/bin/setWLSEnv.sh \
    && java weblogic.WLST /u01/software/create_domain.py \
    && chmod +x /u01/software/start.sh \
    && rm -f /u01/software/fmw_12.1.3.0.0_wls.jar

EXPOSE 7001 8453 5556

CMD ["/u01/software/start.sh"]
