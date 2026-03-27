package me.gv7.woodpecker.plugin;

import java.util.HashMap;
import java.util.Map;

public class WoodpeckerPluginManager implements IPluginManager {

    public static final Map<String,String> HEADERS = new HashMap<>();

    static {
        HEADERS.put("Upgrade-Insecure-Requests","1");
        HEADERS.put("User-Agent","Mozilla/5.0 (Windows NT 11.0; Win; x64) AppleWebKit/537.36");
        HEADERS.put("Accept","text/html,application/xhtml+xml,application/xml;q=0.9,image/avif,image/webp,image/apng,*/*;q=0.8,application/signed-exchange;v=b3;q=0.7");
        HEADERS.put("Accept-Encoding","gzip, deflate, br");
        HEADERS.put("Accept-Language","zh-CN,zh;q=0.9,en;q=0.8");
        HEADERS.put("Connection","keep-alive");
        HEADERS.put("Content-Type","application/json;charset=UTF-8");
    }

    @Override
    public void registerPluginManagerCallbacks(IPluginManagerCallbacks callbacks) {
        callbacks.registerVulPlugin(new AJReport_VulPlugin());
    }

}