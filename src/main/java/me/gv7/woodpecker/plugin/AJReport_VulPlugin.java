package me.gv7.woodpecker.plugin;

import me.gv7.woodpecker.plugin.exploit.AJReport_Exp;
import me.gv7.woodpecker.plugin.pocs.AJReport_Poc;

import java.util.Arrays;
import java.util.List;

/**
 * AJReport 漏洞插件主类
 * 实现 IVulPlugin 接口，作为漏洞插件的总入口
 */
public class AJReport_VulPlugin implements IVulPlugin {

    @Override
    public void VulPluginMain(IVulPluginCallbacks callbacks) {
        // 设置插件基本信息
        callbacks.setVulPluginName("AJReport 漏洞插件");
        callbacks.setVulPluginVersion("1.0");
        callbacks.setVulPluginPath("me.gv7.woodpecker.plugin.AJReport_VulPlugin");
        callbacks.setVulPluginAuthor("me.gv7");

        // 设置漏洞基本信息
        callbacks.setVulName("AJReport 未授权读取信息与RCE漏洞");
        callbacks.setVulId("CVE-2023-4754");
        callbacks.setVulCVSS(9.8);
        callbacks.setVulAuthor("me.gv7");
        callbacks.setVulSeverity("CRITICAL");
        callbacks.setVulCategory(IVulPluginCallbacks.VUL_CATEGORY_RCE);
        callbacks.setVulProduct("积木报表 AJReport");
        callbacks.setVulScope("全版本");
        callbacks.setVulDescription("AJReport 存在未授权读取信息漏洞和未授权 RCE 漏洞，攻击者无需认证即可利用");
        callbacks.setVulDisclosureTime("2023-09-04");

        // 初始化插件助手
        IPluginHelper pluginHelper = callbacks.getPluginHelper();
        if (pluginHelper != null) {
            // 将 pluginHelper 设置给 EXP 类
            AJReport_Exp.setPluginHelper(pluginHelper);
            // 将 pluginHelper 设置给 POC 类
            AJReport_Poc.setPluginHelper(pluginHelper);
        }

        // 注册 POC
        callbacks.registerPoc(new AJReport_Poc());

        // 注册 EXP
        List<IExploit> exploits = Arrays.asList(new AJReport_Exp());
        callbacks.registerExploit(exploits);
    }
}