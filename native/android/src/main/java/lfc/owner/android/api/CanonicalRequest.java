package lfc.owner.android.api;

import java.nio.charset.StandardCharsets;
import java.util.Map;
import java.util.List;
import java.util.TreeMap;

/** Canonical scalar request body for the owning LFC command API, not a general serializer. */
final class CanonicalRequest {
    private CanonicalRequest(){}
    static byte[] encode(Map<String,Object> values){return encode(values,8192);}
    static byte[] encode(Map<String,Object> values,int limit){
        if(values==null||limit<=0||limit>262144)throw new IllegalArgumentException("Invalid request");
        StringBuilder out=new StringBuilder();write(out,values,0,limit);
        byte[] raw=out.toString().getBytes(StandardCharsets.UTF_8);
        if(raw.length>limit)throw new IllegalArgumentException("Request too large");return raw;
    }
    private static void write(StringBuilder out,Object value,int depth,int limit){
        if(depth>16||out.length()>limit)throw new IllegalArgumentException("Invalid request bounds");
        if(value instanceof Map){
            Map<?,?> map=(Map<?,?>)value;if(map.size()>32)throw new IllegalArgumentException("Too many request fields");
            TreeMap<String,Object> sorted=new TreeMap<>();
            for(Map.Entry<?,?> item:map.entrySet()){
                if(!(item.getKey() instanceof String)||!((String)item.getKey()).matches("[a-z][a-z0-9_]{0,39}"))throw new IllegalArgumentException("Invalid request field");
                sorted.put((String)item.getKey(),item.getValue());
            }
            out.append('{');boolean first=true;
            for(Map.Entry<String,Object> item:sorted.entrySet()){
                if(!first)out.append(',');first=false;quote(out,item.getKey());out.append(':');write(out,item.getValue(),depth+1,limit);
            }out.append('}');
        }else if(value instanceof List){
            List<?> list=(List<?>)value;if(list.size()>512)throw new IllegalArgumentException("Too many request rows");
            out.append('[');boolean first=true;for(Object item:list){if(!first)out.append(',');first=false;write(out,item,depth+1,limit);}out.append(']');
        }else if(value==null)out.append("null");
        else if(value instanceof String)quote(out,(String)value);
        else if(value instanceof Integer||value instanceof Long){
            long n=((Number)value).longValue();if(n< -9007199254740991L||n>9007199254740991L)throw new IllegalArgumentException("Invalid integer");out.append(n);
        }else if(value instanceof Boolean)out.append(value.toString());
        else throw new IllegalArgumentException("Invalid request value");
    }
    private static void quote(StringBuilder out,String value){
        if(value.length()>4096)throw new IllegalArgumentException("Invalid request string");
        out.append('"');
        for(int i=0;i<value.length();i++){
            char c=value.charAt(i);
            if(c=='"'||c=='\\')out.append('\\').append(c);
            else if(c=='\n')out.append("\\n");
            else if(c=='\r')out.append("\\r");
            else if(c=='\t')out.append("\\t");
            else if(c=='\b')out.append("\\b");
            else if(c=='\f')out.append("\\f");
            else if(c<32){out.append("\\u00");out.append(Character.forDigit(c>>4,16)).append(Character.forDigit(c&15,16));}
            else if(Character.isHighSurrogate(c)){
                if(i+1>=value.length()||!Character.isLowSurrogate(value.charAt(i+1)))throw new IllegalArgumentException("Invalid unicode");
                out.append(c).append(value.charAt(++i));
            }else if(Character.isLowSurrogate(c))throw new IllegalArgumentException("Invalid unicode");
            else out.append(c);
        }
        out.append('"');
    }
}
