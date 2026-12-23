<?php
declare(strict_types=1);
namespace ServiceDesk\Services;

/** Immutable, untrusted client-supplied diagnostic context; never an identity source. */
final class TicketClientContext
{
    public static function normalize(array $values): ?array
    {
        if(count($values)>16)return null;
        foreach($values as $key=>$value){
            if(!is_string($key)||preg_match('/\A\p{L}(?:[^\p{C}\p{Z}]| ){0,47}\z/u',$key)!==1||str_ends_with($key,' ')||!is_string($value)||strlen($value)>1024||preg_match('//u',$value)!==1||preg_match('/\p{C}/u',$value)!==0||preg_match_all('/./us',$value)>256)return null;
        }
        ksort($values,SORT_STRING);
        if(strlen(json_encode((object)$values,JSON_UNESCAPED_UNICODE|JSON_UNESCAPED_SLASHES|JSON_THROW_ON_ERROR))>4096)return null;
        return $values;
    }
}
